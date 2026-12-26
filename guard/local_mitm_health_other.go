//go:build !darwin

package main

import "agentic-agent/internal/telemetry"

func newPlatformLocalMITMTrustMonitor(
	_ string,
	_ string,
	_ func(telemetry.LocalMITMHealthSnapshot),
) *localMITMTrustMonitor {
	return newLocalMITMTrustMonitor(localMITMTrustCheckInterval, nil, nil)
}
