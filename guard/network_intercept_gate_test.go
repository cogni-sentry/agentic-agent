package main

import (
	"strings"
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

func TestPausedTrafficIsReportedBeforeActivationGate(t *testing.T) {
	eligible, state, message := networkInterceptGateDecision(
		transparent.BridgeStatus{TrafficEnabled: false},
		nil,
		false,
		false,
		true,
	)
	if eligible || state != "paused" ||
		!strings.Contains(message, "Traffic auditing is paused") {
		t.Fatalf("paused gate decision eligible=%t state=%q message=%q", eligible, state, message)
	}

	eligible, state, _ = networkInterceptGateDecision(
		transparent.BridgeStatus{TrafficEnabled: true},
		nil,
		false,
		false,
		true,
	)
	if eligible || state != "waiting" {
		t.Fatalf("unready activation decision eligible=%t state=%q", eligible, state)
	}
}
