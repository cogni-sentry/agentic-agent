//go:build windows

package main

import (
	"context"
	"time"

	"agentic-agent/guard/platform/windows/netstat"
	"agentic-agent/internal/appwatch"
	"agentic-agent/internal/telemetry"
)

// startPlatformObservers records the running application inventory on Windows.
// Windows has no PF first hop that would surface processes by itself, so the
// dashboard would otherwise only show applications after their first flow. The
// watcher keeps the process list (and therefore the per-application proxy
// switches) populated for every running program with a readable image path.
func startPlatformObservers(ctx context.Context, store *telemetry.Store, interval time.Duration) {
	if store == nil {
		return
	}
	resolver := netstat.NewResolver()
	watcher := &appwatch.Watcher{
		Interval: interval,
		Refresh:  30 * time.Second,
		Store:    store,
		Source: func() ([]telemetry.ProcessInfo, error) {
			apps, err := resolver.RunningApps()
			if err != nil {
				return nil, err
			}
			processes := make([]telemetry.ProcessInfo, 0, len(apps))
			for _, app := range apps {
				if app.Path == "" {
					continue
				}
				processes = append(processes, telemetry.ProcessInfo{
					PID:        app.PID,
					Name:       app.Name,
					Executable: app.Path,
				})
			}
			return processes, nil
		},
	}
	watcher.Start(ctx)
}
