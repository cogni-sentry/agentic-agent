package reproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/telemetry"
)

const DefaultPorts = "80,443"

type Config struct {
	Resolver            telemetry.ProcessResolver
	Match               func(telemetry.ProcessInfo) bool
	MatchConnection     func(Connection) bool
	Ports               []int
	ExcludePorts        []int
	AllPorts            bool
	IncludeUnidentified bool
}

type Result struct {
	Inspected       int      `json:"inspected"`
	Matched         int      `json:"matched"`
	Reset           int      `json:"reset"`
	Unsupported     int      `json:"unsupported,omitempty"`
	NetworkServices int      `json:"network_services"`
	Targets         []string `json:"targets,omitempty"`
	Errors          []string `json:"errors,omitempty"`
}

// Connection is one established TCP socket reported by the operating system.
type Connection struct {
	Local  string
	Remote string
	PID    int
	UID    int
	Name   string
}

type connection = Connection

type resetOutcome struct {
	Reset          bool
	Unsupported    bool
	NetworkService bool
}

func Reapply(ctx context.Context, config Config) (Result, error) {
	if config.Resolver == nil {
		return Result{}, errors.New("process resolver is required")
	}
	if config.Match == nil {
		return Result{}, errors.New("connection matcher is required")
	}
	var ports []int
	if !config.AllPorts {
		var err error
		ports, err = normalizePorts(config.Ports)
		if err != nil {
			return Result{}, err
		}
	}
	excludedPorts, err := normalizeExcludedPorts(config.ExcludePorts)
	if err != nil {
		return Result{}, err
	}
	connections, err := listConnections(ctx, ports, excludedPorts)
	if err != nil {
		return Result{}, err
	}

	result := Result{Inspected: len(connections)}
	targets := make(map[string]bool)
	seen := make(map[string]bool)
	terminatedNetworkServices := make(map[int]bool)
	for _, connection := range connections {
		key := strings.Join([]string{
			strconv.Itoa(connection.PID),
			connection.Local,
			connection.Remote,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		var process telemetry.ProcessInfo
		var lookupErr error
		if connectionResolver, ok := config.Resolver.(telemetry.ConnectionProcessResolver); ok {
			process, lookupErr = connectionResolver.LookupConnection(
				ctx,
				connection.Local,
				connection.Remote,
			)
		} else {
			process, lookupErr = config.Resolver.Lookup(ctx, connection.Local)
		}
		if lookupErr != nil && !config.IncludeUnidentified {
			continue
		}
		if lookupErr == nil && !config.Match(process) {
			continue
		}
		if config.MatchConnection != nil && !config.MatchConnection(connection) {
			continue
		}
		result.Matched++
		if terminatedNetworkServices[connection.PID] {
			result.Reset++
			targets[connection.Remote] = true
			continue
		}
		outcome, resetErr := resetConnection(ctx, connection, process)
		if outcome.Reset {
			result.Reset++
		}
		if outcome.Unsupported {
			result.Unsupported++
		}
		if outcome.NetworkService {
			result.NetworkServices++
			if outcome.Reset {
				terminatedNetworkServices[connection.PID] = true
			}
		}
		targets[connection.Remote] = true
		if resetErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf(
				"%s -> %s (pid %d): %v",
				connection.Local,
				connection.Remote,
				connection.PID,
				resetErr,
			))
		}
	}
	for target := range targets {
		result.Targets = append(result.Targets, target)
	}
	sort.Strings(result.Targets)
	if len(result.Errors) > 0 {
		return result, errors.New(strings.Join(result.Errors, "; "))
	}
	return result, nil
}

func normalizePorts(values []int) ([]int, error) {
	if len(values) == 0 {
		values = []int{80, 443}
	}
	seen := make(map[int]bool)
	ports := make([]int, 0, len(values))
	for _, port := range values {
		if port != 80 && port != 443 {
			return nil, fmt.Errorf("unsupported reproxy port %d", port)
		}
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

func normalizeExcludedPorts(values []int) ([]int, error) {
	seen := make(map[int]bool)
	ports := make([]int, 0, len(values))
	for _, port := range values {
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("invalid excluded TCP port %d", port)
		}
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

func portAllowed(remote string, ports []int) bool {
	if len(ports) == 0 {
		ip := net.ParseIP(endpointIP(remote))
		return ip == nil || !ip.IsLoopback()
	}
	_, value, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(value)
	if err != nil {
		return false
	}
	for _, allowed := range ports {
		if port == allowed {
			return true
		}
	}
	return false
}

func connectionPortAllowed(remote string, ports, excludedPorts []int) bool {
	if !portAllowed(remote, ports) {
		return false
	}
	port, ok := remotePort(remote)
	if !ok {
		return len(excludedPorts) == 0
	}
	for _, excluded := range excludedPorts {
		if port == excluded {
			return false
		}
	}
	return true
}

func remotePort(remote string) (int, bool) {
	_, value, err := net.SplitHostPort(remote)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(value)
	return port, err == nil
}

func endpointIP(endpoint string) string {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	return strings.Trim(host, "[]")
}

func isNetworkServiceCommand(command string) bool {
	command = strings.ToLower(command)
	return strings.Contains(command, "network.mojom.networkservice") ||
		strings.Contains(command, "--utility-sub-type=network") ||
		strings.Contains(command, "com.apple.webkit.networking")
}

func waitConnectionReset(ctx context.Context, connection connection) bool {
	// The operating system may report the old socket for a short transition through
	// LAST_ACK or FIN_WAIT. Recheck long enough to avoid reporting a reset as
	// failed after the client has already stopped sending on that socket.
	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return !connectionAlive(ctx, connection)
	}
}
