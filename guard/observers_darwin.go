//go:build darwin

package main

import (
	"context"
	"time"

	"agentic-agent/internal/telemetry"
)

// startPlatformObservers is a no-op on macOS: PF flows and the AI asset scanner
// already populate the process inventory.
func startPlatformObservers(_ context.Context, _ *telemetry.Store, _ time.Duration) {}
