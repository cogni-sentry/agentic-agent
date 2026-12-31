//go:build !darwin

package main

import "agentic-agent/internal/telemetry"

func newPlatformLocalMITMTrustMonitor(
	_ string,
	_ string,
	update func(telemetry.LocalMITMHealthSnapshot),
) *localMITMTrustMonitor {
	return newLocalMITMTrustMonitor(localMITMTrustCheckInterval, nil, update)
}
