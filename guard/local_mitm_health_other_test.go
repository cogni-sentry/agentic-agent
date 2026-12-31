//go:build !darwin

package main

import (
	"context"
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestPlatformLocalMITMTrustMonitorPublishesReadyState(t *testing.T) {
	var published telemetry.LocalMITMHealthSnapshot
	monitor := newPlatformLocalMITMTrustMonitor(
		"/unused/local-mitm-ca.crt",
		"test-fingerprint",
		func(snapshot telemetry.LocalMITMHealthSnapshot) {
			published = snapshot
		},
	)
	snapshot := monitor.Refresh(context.Background())
	if snapshot.Supported || !snapshot.Ready ||
		!snapshot.CertificateTrusted ||
		snapshot.State != localMITMTrustStateUnsupported ||
		snapshot.CheckedAt.IsZero() {
		t.Fatalf("platform local MITM health = %#v", snapshot)
	}
	if published != snapshot {
		t.Fatalf("store snapshot = %#v, want %#v", published, snapshot)
	}
}
