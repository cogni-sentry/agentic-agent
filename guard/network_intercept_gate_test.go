package main

import (
	"testing"

	"agentic-agent/internal/transparent"
)

func TestRelayInterceptEligibleKeepsCaptureDuringManagementOutage(t *testing.T) {
	status := transparent.BridgeStatus{
		TrafficEnabled:   true,
		Ready:            true,
		GatewayAvailable: true,
	}
	if !relayInterceptEligible(status, true, nil) {
		t.Fatal("terminal capture stopped during a management-plane outage")
	}
	if !relayInterceptEligible(status, true, func() bool { return false }) {
		t.Fatal("terminal capture stopped while the origin relay was reconnecting")
	}
	if !relayInterceptEligible(status, true, func() bool { return true }) {
		t.Fatal("registered relay was not eligible for interception")
	}
	if !relayInterceptEligible(status, false, nil) {
		t.Fatal("non-relay interception unexpectedly required a relay")
	}
	status.Ready = false
	if !relayInterceptEligible(status, false, nil) {
		t.Fatal("management unavailability unexpectedly disabled capture")
	}
	status.TrafficEnabled = false
	if relayInterceptEligible(status, false, nil) {
		t.Fatal("paused traffic interception was unexpectedly enabled")
	}
}
