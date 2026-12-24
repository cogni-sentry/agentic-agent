//go:build darwin

package main

import (
	"time"

	"agentic-agent/internal/telemetry"
)

// newProcessResolver returns the macOS endpoint resolver. The cached variant is
// used because explicit/system-proxy requests now also resolve their socket
// owner, and an uncached resolver would run lsof for every proxied request.
func newProcessResolver() telemetry.ProcessResolver {
	return telemetry.NewCachedLsofResolver(10 * time.Second)
}
