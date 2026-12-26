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

func networkInterceptGateDecision(
	status transparent.BridgeStatus,
	statusErr error,
	activationReady bool,
	relayRequired bool,
	relayReady bool,
) (bool, string, string) {
	if statusErr == nil && !relayInterceptEligible(
		status,
		relayRequired,
		func() bool { return relayReady },
	) {
		if !status.TrafficEnabled {
			return false, "paused", "Traffic auditing is paused; PF interception is disabled"
		}
		if !relayReady {
			return false, "degraded", "Terminal origin relay is not registered; PF interception is disabled"
		}
		return false, "degraded", "Gateway data plane is not ready; routing directly"
	}
	if !activationReady {
		return false, "waiting", "Local proxy and matching components are not ready; routing directly"
	}
	return true, "", ""
}
