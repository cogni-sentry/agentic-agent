package main

import (
	"context"
	"log"
	"sync"
	"time"

	"agentic-agent/internal/telemetry"
)

const localMITMTrustCheckInterval = 10 * time.Second

type localMITMTrustMonitor struct {
	mu       sync.RWMutex
	snapshot telemetry.LocalMITMHealthSnapshot
	probe    func(context.Context) telemetry.LocalMITMHealthSnapshot
	update   func(telemetry.LocalMITMHealthSnapshot)
	interval time.Duration
}

func newLocalMITMTrustMonitor(
	interval time.Duration,
	probe func(context.Context) telemetry.LocalMITMHealthSnapshot,
	update func(telemetry.LocalMITMHealthSnapshot),
) *localMITMTrustMonitor {
	if interval <= 0 {
		interval = localMITMTrustCheckInterval
	}
	return &localMITMTrustMonitor{
		snapshot: telemetry.LocalMITMHealthSnapshot{
			Supported:          probe != nil,
			Ready:              probe == nil,
			CertificateTrusted: probe == nil,
			State:              localMITMTrustStateUnsupported,
			Message:            "当前平台不使用系统根证书信任检查",
			CheckedAt:          time.Now().UTC(),
		},
		probe:    probe,
		update:   update,
		interval: interval,
	}
}

func (monitor *localMITMTrustMonitor) Refresh(ctx context.Context) telemetry.LocalMITMHealthSnapshot {
	if monitor == nil {
		return telemetry.LocalMITMHealthSnapshot{}
	}
	if monitor.probe == nil {
		snapshot := monitor.Current()
		if monitor.update != nil {
			monitor.update(snapshot)
		}
		return snapshot
	}
	next := monitor.probe(ctx)
	monitor.mu.Lock()
	previous := monitor.snapshot
	monitor.snapshot = next
	monitor.mu.Unlock()
	if previous.State != next.State || previous.Ready != next.Ready {
		if next.LastError != "" {
			log.Printf(
				"local MITM trust health changed: state=%s ready=%t error=%s",
				next.State,
				next.Ready,
				next.LastError,
			)
		} else {
			log.Printf(
				"local MITM trust health changed: state=%s ready=%t",
				next.State,
				next.Ready,
			)
		}
	}
	if monitor.update != nil {
		monitor.update(next)
	}
	return next
}

func (monitor *localMITMTrustMonitor) Run(ctx context.Context) {
	if monitor == nil || monitor.probe == nil {
		return
	}
	ticker := time.NewTicker(monitor.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			monitor.Refresh(ctx)
		}
	}
}

func (monitor *localMITMTrustMonitor) Current() telemetry.LocalMITMHealthSnapshot {
	if monitor == nil {
		return telemetry.LocalMITMHealthSnapshot{}
	}
	monitor.mu.RLock()
	defer monitor.mu.RUnlock()
	return monitor.snapshot
}

func (monitor *localMITMTrustMonitor) Ready() bool {
	if monitor == nil {
		return true
	}
	snapshot := monitor.Current()
	return !snapshot.Supported || snapshot.Ready
}

func (monitor *localMITMTrustMonitor) Issue() (string, string) {
	if monitor == nil {
		return "", ""
	}
	snapshot := monitor.Current()
	if !snapshot.Supported || snapshot.Ready {
		return "", ""
	}
	return snapshot.State, snapshot.Message
}

const (
	localMITMTrustStateUnsupported  = "unsupported"
	localMITMTrustStateReady        = "ready"
	localMITMTrustStateNotInstalled = "not_installed"
	localMITMTrustStateUntrusted    = "untrusted"
	localMITMTrustStateUnavailable  = "unavailable"
)
