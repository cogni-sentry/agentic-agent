//go:build linux

package reproxy

import (
	"context"

	"agentic-agent/internal/telemetry"
)

func listConnections(
	ctx context.Context,
	ports, excludedPorts []int,
) ([]connection, error) {
	records, err := telemetry.LinuxEstablishedSocketConnections(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]connection, 0, len(records))
	for _, record := range records {
		if record.PID <= 0 || record.UID <= 0 ||
			!connectionPortAllowed(record.Remote, ports, excludedPorts) {
			continue
		}
		result = append(result, connection{
			Local:  record.Local,
			Remote: record.Remote,
			PID:    record.PID,
			UID:    record.UID,
			Name:   record.Name,
		})
	}
	return result, nil
}

func connectionAlive(ctx context.Context, target connection) bool {
	records, err := telemetry.LinuxEstablishedSocketConnections(ctx)
	if err != nil {
		return true
	}
	for _, record := range records {
		if record.PID == target.PID &&
			record.Local == target.Local &&
			record.Remote == target.Remote {
			return true
		}
	}
	return false
}
