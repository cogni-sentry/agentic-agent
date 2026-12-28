//go:build darwin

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
	commandText := processCommandLine(ctx, target.PID)
	if isNetworkServiceCommand(commandText) {
		if killErr := terminateNetworkService(target.PID); killErr == nil {
			return resetOutcome{Reset: true, NetworkService: true}, nil
		} else {
			return resetOutcome{NetworkService: true}, fmt.Errorf(
				"restart macOS network service for established connection %s -> %s: %w",
				target.Local,
				target.Remote,
				killErr,
			)
		}
	}
	// macOS does not expose a per-socket TCB reset API. Waiting here only
	// delays network-wide reconciliation while leaving this live socket
	// untouched. Report the platform limitation instead of turning every
	// ordinary established socket into a failed reproxy operation; the user
	// can restart the owning app if an immediate reconnection is required.
	return resetOutcome{Unsupported: true}, nil
}
