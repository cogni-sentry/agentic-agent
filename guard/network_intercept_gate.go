package main

import "agentic-agent/internal/transparent"

// relayInterceptEligible keeps terminal capture active during management-plane
// outages. The local proxy falls back to direct AI forwarding while Gateway or
// origin relay is unavailable.
func relayInterceptEligible(
	status transparent.BridgeStatus,
	relayRequired bool,
	relayReady func() bool,
) bool {
	return status.TrafficEnabled
}
