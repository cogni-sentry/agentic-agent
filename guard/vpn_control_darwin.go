//go:build darwin

package main

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type darwinVPNInterfaceInfo struct {
	Addresses map[string]struct{}
}

func parseDarwinPIDText(output string) map[int]string {
	result := make(map[int]string)
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		separator := strings.IndexAny(line, " \t")
		if separator < 1 {
			continue
		}
		pid, err := strconv.Atoi(line[:separator])
		if err != nil {
			continue
		}
		result[pid] = strings.TrimSpace(line[separator:])
	}
	return result
}

func darwinVPNProcessFamilyRoot(executable string) string {
	executable = strings.TrimSpace(executable)
	if executable == "" {
		return ""
	}
	if marker := strings.Index(executable, ".app/"); marker >= 0 {
		return executable[:marker+len(".app")]
	}
	directory := filepath.Dir(executable)
	switch directory {
	case "/", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin":
		return executable
	default:
		return directory
	}
}

func darwinVPNProcessFamilyRoots(
	interfaces map[string]darwinVPNInterfaceInfo,
	executables map[int]string,
	arguments map[int]string,
) []string {
	seen := make(map[string]struct{})
	for pid, commandLine := range arguments {
		fields := strings.Fields(commandLine)
		mentionsInterface := false
		for _, field := range fields {
			if _, ok := interfaces[field]; ok {
				mentionsInterface = true
				break
			}
		}
		if !mentionsInterface {
			continue
		}
		root := darwinVPNProcessFamilyRoot(executables[pid])
		if root != "" {
			seen[root] = struct{}{}
		}
	}
	if len(seen) == 0 {
		for _, executable := range executables {
			lower := strings.ToLower(executable)
			if !strings.Contains(lower, "wireguard") &&
				!strings.Contains(lower, "openvpn") &&
				!strings.Contains(lower, "tailscaled") &&
				!strings.Contains(lower, "vpnagent") &&
				!strings.Contains(lower, "globalprotect") &&
				!strings.Contains(lower, "anyconnect") {
				continue
			}
			root := darwinVPNProcessFamilyRoot(executable)
			if root != "" {
				seen[root] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(seen))
	for root := range seen {
		result = append(result, root)
	}
	sort.Strings(result)
	return result
}

func darwinProcessInVPNFamily(executable string, roots []string) bool {
	executable = strings.TrimSpace(executable)
	for _, root := range roots {
		if executable == root || strings.HasPrefix(executable, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func darwinVPNFamilyPIDs(
	executables map[int]string,
	familyRoots []string,
) []int {
	pids := make([]int, 0)
	for pid, executable := range executables {
		if darwinProcessInVPNFamily(executable, familyRoots) {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	return pids
}

func parseDarwinVPNControlEndpoints(
	lsofOutput string,
	vpnAddresses map[string]struct{},
	executables map[int]string,
	familyRoots []string,
) []string {
	seen := make(map[string]struct{})
	addIPv4Endpoint := func(host, port string) {
		address := net.ParseIP(strings.Trim(host, "[]"))
		if address == nil || address.To4() == nil {
			return
		}
		seen[net.JoinHostPort(address.To4().String(), port)] = struct{}{}
	}
	currentPID := 0
	for _, line := range strings.Split(lsofOutput, "\n") {
		if strings.HasPrefix(line, "p") {
			currentPID, _ = strconv.Atoi(strings.TrimSpace(line[1:]))
			continue
		}
		if currentPID == 0 ||
			!darwinProcessInVPNFamily(executables[currentPID], familyRoots) ||
			!strings.HasPrefix(line, "n") {
			continue
		}
		local, remote, connected := strings.Cut(
			strings.TrimSpace(line[1:]),
			"->",
		)
		localHost, localPort, err := net.SplitHostPort(local)
		if err != nil {
			continue
		}
		if _, ok := vpnAddresses[strings.Trim(localHost, "[]")]; !ok {
			continue
		}
		if !connected {
			// A VPN helper control RPC can be a listening TCP service bound
			// directly to the tunnel address. Exempt that service as soon as
			// its interface appears: waiting for an established client socket
			// misses short-lived RPC attempts during VPN connection setup and
			// makes the tunnel depend on a connection Guard has itself
			// intercepted.
			addIPv4Endpoint(localHost, localPort)
			continue
		}
		remoteHost, remotePort, err := net.SplitHostPort(remote)
		if err != nil {
			continue
		}
		addIPv4Endpoint(remoteHost, remotePort)
	}
	result := make([]string, 0, len(seen))
	for endpoint := range seen {
		result = append(result, endpoint)
	}
	sort.Strings(result)
	return result
}

func discoverDarwinVPNInterfaceInfo(
	_ context.Context,
) map[string]darwinVPNInterfaceInfo {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	result := make(map[string]darwinVPNInterfaceInfo)
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 ||
			networkInterface.Flags&net.FlagRunning == 0 ||
			!darwinVPNInterfaceNameCandidate(networkInterface.Name) {
			continue
		}
		interfaceAddresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		addresses := make(map[string]struct{})
		for _, networkAddress := range interfaceAddresses {
			ip, _, parseErr := net.ParseCIDR(networkAddress.String())
			if parseErr != nil || ip == nil {
				continue
			}
			if ip.IsLinkLocalUnicast() {
				continue
			}
			if ipv4 := ip.To4(); ipv4 != nil {
				addresses[ipv4.String()] = struct{}{}
				continue
			}
			addresses[ip.String()] = struct{}{}
		}
		if len(addresses) > 0 {
			result[networkInterface.Name] = darwinVPNInterfaceInfo{Addresses: addresses}
		}
	}
	return result
}

func darwinVPNInterfaceNameCandidate(name string) bool {
	return strings.HasPrefix(name, "utun") ||
		strings.HasPrefix(name, "ipsec") ||
		strings.HasPrefix(name, "tun") ||
		strings.HasPrefix(name, "ppp") ||
		strings.HasPrefix(name, "tap")
}

func darwinVPNInterfaceNames(ctx context.Context) []string {
	return darwinVPNInterfaceNamesFromInfo(discoverDarwinVPNInterfaceInfo(ctx))
}

func darwinVPNInterfaceNamesFromInfo(
	interfaces map[string]darwinVPNInterfaceInfo,
) []string {
	names := make([]string, 0, len(interfaces))
	for name, info := range interfaces {
		proxyTunnel := false
		for value := range info.Addresses {
			address := net.ParseIP(value).To4()
			if address != nil && address[0] == 198 &&
				(address[1] == 18 || address[1] == 19) {
				proxyTunnel = true
				break
			}
		}
		if !proxyTunnel {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func discoverDarwinVPNControlEndpoints(ctx context.Context) []string {
	return discoverDarwinVPNControlEndpointsFromInfo(
		ctx,
		discoverDarwinVPNInterfaceInfo(ctx),
	)
}

func discoverDarwinVPNControlEndpointsFromInfo(
	ctx context.Context,
	interfaces map[string]darwinVPNInterfaceInfo,
) []string {
	if len(interfaces) == 0 {
		return nil
	}
	commandContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	processOutput, err := exec.CommandContext(commandContext, "/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil
	}
	argumentOutput, err := exec.CommandContext(
		commandContext,
		"/bin/ps",
		"-axo",
		"pid=,args=",
	).Output()
	if err != nil {
		return nil
	}
	executables := parseDarwinPIDText(string(processOutput))
	arguments := parseDarwinPIDText(string(argumentOutput))
	familyRoots := darwinVPNProcessFamilyRoots(interfaces, executables, arguments)
	if len(familyRoots) == 0 {
		return nil
	}
	familyPIDs := darwinVPNFamilyPIDs(executables, familyRoots)
	if len(familyPIDs) == 0 {
		return nil
	}
	pidValues := make([]string, len(familyPIDs))
	for index, pid := range familyPIDs {
		pidValues[index] = strconv.Itoa(pid)
	}
	lsofOutput, err := exec.CommandContext(
		commandContext,
		"/usr/sbin/lsof",
		"-nP",
		"-iTCP",
		"-a",
		"-p",
		strings.Join(pidValues, ","),
		"-Fpcn",
	).Output()
	if err != nil {
		return nil
	}
	addresses := make(map[string]struct{})
	for _, info := range interfaces {
		for address := range info.Addresses {
			addresses[address] = struct{}{}
		}
	}
	return parseDarwinVPNControlEndpoints(
		string(lsofOutput),
		addresses,
		executables,
		familyRoots,
	)
}

func mergeDarwinStringSet(existing, discovered []string) []string {
	merged := make(map[string]struct{}, len(existing)+len(discovered))
	for _, value := range existing {
		merged[value] = struct{}{}
	}
	for _, value := range discovered {
		merged[value] = struct{}{}
	}
	result := make([]string, 0, len(merged))
	for value := range merged {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
