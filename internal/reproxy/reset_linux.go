//go:build linux

package reproxy

import (
	"context"
	"fmt"

	"agentic-agent/internal/telemetry"
)

func resetConnection(
	ctx context.Context,
	target connection,
	_ telemetry.ProcessInfo,
) (resetOutcome, error) {
	err := telemetry.LinuxDestroyTCPConnection(ctx, target.Local, target.Remote)
	if err == nil && waitConnectionReset(ctx, target) {
		return resetOutcome{Reset: true}, nil
	}
	if err != nil {
		return resetOutcome{}, fmt.Errorf("sock_diag reset: %w", err)
	}
	return resetOutcome{}, fmt.Errorf("connection survived sock_diag reset: %s -> %s", target.Local, target.Remote)
}
