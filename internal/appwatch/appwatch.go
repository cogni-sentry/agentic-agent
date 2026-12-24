// Package appwatch periodically enumerates running applications and records
// them in the telemetry store, so the guard dashboard can offer a per-application
// proxy switch even before that application opens a connection.
package appwatch

import (
	"context"
	"log"
	"time"

	"agentic-agent/internal/telemetry"
)

// Source returns the currently running applications. Windows supplies a
// toolhelp-based enumerator; other platforms may leave the watcher unused.
type Source func() ([]telemetry.ProcessInfo, error)

// Watcher is a best-effort background scanner. Failures are logged and never
// stop the loop: process enumeration can be denied transiently on Windows.
type Watcher struct {
	Interval time.Duration
	Refresh  time.Duration
	Source   Source
	Store    *telemetry.Store
	Logf     func(format string, arguments ...any)
}

// Start launches the scan loop on its own goroutine.
func (watcher *Watcher) Start(ctx context.Context) {
	go watcher.run(ctx)
}

func (watcher *Watcher) run(ctx context.Context) {
	interval := watcher.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	watcher.scan()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			watcher.scan()
		}
	}
}

func (watcher *Watcher) scan() {
	if watcher.Source == nil || watcher.Store == nil {
		return
	}
	apps, err := watcher.Source()
	if err != nil {
		watcher.logf("app watch: enumerate running applications: %v", err)
		return
	}
	watcher.Store.ObserveProcesses(apps, watcher.Refresh)
	watcher.Store.ReplaceRunningProcesses(apps, time.Now().UTC())
}

func (watcher *Watcher) logf(format string, arguments ...any) {
	if watcher.Logf != nil {
		watcher.Logf(format, arguments...)
		return
	}
	log.Printf(format, arguments...)
}
