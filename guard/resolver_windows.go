//go:build windows

package main

import (
	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/telemetry"
)

// newProcessResolver returns the Windows endpoint resolver, which reads the TCP
// owner-PID table instead of shelling out to lsof.
func newProcessResolver() telemetry.ProcessResolver {
	return netstat.NewResolver()
}
