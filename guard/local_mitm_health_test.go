package main

import (
	"context"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestLocalMITMTrustMonitorMakesBlockingStateObservable(t *testing.T) {
	updates := make(chan telemetry.LocalMITMHealthSnapshot, 2)
	monitor := newLocalMITMTrustMonitor(
		time.Minute,
		func(context.Context) telemetry.LocalMITMHealthSnapshot {
			return telemetry.LocalMITMHealthSnapshot{
				Supported: true,
				State:     localMITMTrustStateUntrusted,
				Message:   "MITM root is not trusted",
			}
		},
		func(snapshot telemetry.LocalMITMHealthSnapshot) {
			updates <- snapshot
		},
	)
	snapshot := monitor.Refresh(context.Background())
	if snapshot.Ready || snapshot.CertificateTrusted {
		t.Fatalf("untrusted MITM state unexpectedly reported ready: %#v", snapshot)
	}
	if monitor.Ready() {
		t.Fatal("untrusted MITM state did not block activation")
	}
	state, message := monitor.Issue()
	if state != localMITMTrustStateUntrusted || message != "MITM root is not trusted" {
		t.Fatalf("Issue() = %q, %q", state, message)
	}
	select {
	case update := <-updates:
		if update.State != localMITMTrustStateUntrusted {
			t.Fatalf("update state = %q", update.State)
		}
	default:
		t.Fatal("trust monitor did not publish its state")
	}
}

func TestLocalMITMTrustMonitorAllowsActivationAfterRepair(t *testing.T) {
	trusted := false
	monitor := newLocalMITMTrustMonitor(
		time.Minute,
		func(context.Context) telemetry.LocalMITMHealthSnapshot {
			return telemetry.LocalMITMHealthSnapshot{
				Supported:          true,
				Ready:              trusted,
				CertificateTrusted: trusted,
				State: map[bool]string{
					true:  localMITMTrustStateReady,
					false: localMITMTrustStateUntrusted,
				}[trusted],
			}
		},
		nil,
	)
	monitor.Refresh(context.Background())
	if monitor.Ready() {
		t.Fatal("initial untrusted state unexpectedly allowed activation")
	}
	trusted = true
	monitor.Refresh(context.Background())
	if !monitor.Ready() {
		t.Fatal("repaired trust state did not allow activation")
	}
	if state, message := monitor.Issue(); state != "" || message != "" {
		t.Fatalf("repaired monitor still reported issue %q, %q", state, message)
	}
}

func TestLocalMITMTrustMonitorPublishesPlatformReadySnapshotWithoutProbe(
	t *testing.T,
) {
	updates := make(chan telemetry.LocalMITMHealthSnapshot, 1)
	monitor := newLocalMITMTrustMonitor(
		time.Minute,
		nil,
		func(snapshot telemetry.LocalMITMHealthSnapshot) {
			updates <- snapshot
		},
	)
	snapshot := monitor.Refresh(context.Background())
	if snapshot.Supported || !snapshot.Ready ||
		!snapshot.CertificateTrusted ||
		snapshot.State != localMITMTrustStateUnsupported ||
		snapshot.CheckedAt.IsZero() {
		t.Fatalf("platform-ready MITM snapshot = %#v", snapshot)
	}
	select {
	case update := <-updates:
		if update != snapshot {
			t.Fatalf("published snapshot = %#v, want %#v", update, snapshot)
		}
	default:
		t.Fatal("platform-ready MITM snapshot was not published at startup")
	}
}
