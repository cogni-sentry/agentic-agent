package main

import (
	"agentic-agent/internal/plugins"
	"agentic-agent/internal/runtimecapture"
)

type runtimeCapturePluginController struct {
	manager runtimecapture.Controller
}

func (c runtimeCapturePluginController) Snapshot() plugins.Snapshot {
	snapshot := c.manager.Snapshot()
	return plugins.Snapshot{
		Name: "runtime_capture", Enabled: snapshot.Enabled, Running: snapshot.Running,
		State: snapshot.State, LastError: snapshot.LastError, Details: snapshot,
	}
}

func (c runtimeCapturePluginController) SetEnabled(enabled bool) error {
	return c.manager.SetEnabled(enabled)
}
