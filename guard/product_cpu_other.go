//go:build !linux && !windows

package main

import (
	"context"
	"errors"

	"agentic-agent/internal/telemetry"
)

func startProductCPUGovernor(
	context.Context,
	func() []telemetry.ProcessInfo,
) (func(), error) {
	return func() {}, nil
}

func runProductCPUSync() error {
	return errors.New("product CPU cgroup synchronization is supported only on Linux")
}
