//go:build darwin

package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// discoverRuntimeLocalProxy reads the active macOS system proxy whenever Guard
// starts. VPN clients commonly expose an unauthenticated loopback HTTP/HTTPS
// proxy here; local origin forwarding must keep using it after Guard intercepts
// application traffic.
func discoverRuntimeLocalProxy(guardListen, _ string) (string, bool) {
	probeContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(probeContext, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return "", false
	}
	return selectDarwinRuntimeLocalProxy(string(output), guardListen)
}

func selectDarwinRuntimeLocalProxy(output, guardListen string) (string, bool) {
	for _, endpoint := range parseDarwinRuntimeLocalProxyEndpoints(output, guardListen) {
		if strings.TrimSpace(endpoint) != "" {
			return endpoint, true
		}
	}
	return "", false
}
