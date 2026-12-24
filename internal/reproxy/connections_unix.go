//go:build darwin

package reproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func listConnections(
	ctx context.Context,
	ports, excludedPorts []int,
) ([]connection, error) {
	lsof := lsofPath()
	command := exec.CommandContext(
		ctx,
		lsof,
		"-nP", "-a", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcun",
	)
	output, err := command.CombinedOutput()
	if err != nil && len(bytes.TrimSpace(output)) == 0 {
		return nil, fmt.Errorf("inspect established connections: %w", err)
	}
	return parseConnections(string(output), ports, excludedPorts), nil
}

func parseConnections(output string, ports, excludedPorts []int) []connection {
	var result []connection
	pid := 0
	uid := 0
	name := ""
	for _, line := range strings.Split(output, "\n") {
		if len(line) < 2 {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(value)
			uid = 0
			name = ""
		case 'c':
			name = value
		case 'u':
			uid, _ = strconv.Atoi(value)
		case 'n':
			local, remote, ok := strings.Cut(value, "->")
			if !ok || pid <= 0 || uid <= 0 ||
				!connectionPortAllowed(remote, ports, excludedPorts) {
				continue
			}
			result = append(result, connection{
				Local: local, Remote: remote, PID: pid, UID: uid, Name: name,
			})
		}
	}
	return result
}

func connectionAlive(ctx context.Context, target connection) bool {
	if runtime.GOOS == "darwin" {
		command := exec.CommandContext(ctx, "/usr/sbin/netstat", "-anv", "-p", "tcp")
		if output, err := command.Output(); err == nil {
			return darwinConnectionEstablished(string(output), target)
		}
	}
	lsof := lsofPath()
	command := exec.CommandContext(
		ctx,
		lsof,
		"-nP", "-a", "-p", strconv.Itoa(target.PID), "-iTCP",
		"-sTCP:ESTABLISHED", "-Fpcun",
	)
	output, _ := command.CombinedOutput()
	return strings.Contains(string(output), target.Local+"->"+target.Remote)
}

func darwinConnectionEstablished(output string, target connection) bool {
	localPort := endpointPort(target.Local)
	remotePort := endpointPort(target.Remote)
	if localPort == "" || remotePort == "" {
		return true
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.HasPrefix(fields[0], "tcp") || fields[5] != "ESTABLISHED" {
			continue
		}
		if strings.HasSuffix(fields[3], "."+localPort) &&
			strings.HasSuffix(fields[4], "."+remotePort) {
			return true
		}
	}
	return false
}

func endpointPort(endpoint string) string {
	index := strings.LastIndex(endpoint, ":")
	if index < 0 || index == len(endpoint)-1 {
		return ""
	}
	return endpoint[index+1:]
}

func lsofPath() string {
	if path, err := exec.LookPath("lsof"); err == nil {
		return path
	}
	return "/usr/sbin/lsof"
}

func processCommandLine(ctx context.Context, pid int) string {
	command := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=")
	output, _ := command.Output()
	return strings.TrimSpace(string(output))
}

func terminateNetworkService(pid int) error {
	if pid <= 0 {
		return errors.New("invalid network service PID")
	}
	return exec.Command("/bin/kill", "-TERM", strconv.Itoa(pid)).Run()
}
