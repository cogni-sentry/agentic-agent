//go:build linux

package main

import (
	"agentic-agent/internal/adr"
	"agentic-agent/internal/runtimecapture"
)

func newRuntimeCaptureController(
	options runtimeCaptureOptions,
) (runtimecapture.Controller, error) {
	return adr.NewManager(adr.Config{
		Enabled:              options.Enabled,
		RequireGatewayPolicy: options.RequireGatewayPolicy,
		GatewayPolicyEnabled: options.GatewayPolicyEnabled,
		BinaryPath:           options.BinaryPath,
		CollectorConfig:      options.CollectorConfig,
		WorkDirectory:        options.WorkDirectory,
		TerminalID:           options.TerminalID,
		AppID:                options.AppID,
		TeamID:               options.TeamID,
		BatchDuration:        options.BatchDuration,
		Remote:               options.Remote,
		Targets:              options.Targets,
		LimitProcess:         adr.LimitCollectorCPU,
	})
}
