package main

import (
	"context"
	"runtime"
	"time"

	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/telemetry"
)

func defaultRuntimeCaptureEnabled() bool {
	return runtimeCaptureEnabledByDefault(runtime.GOOS)
}

func runtimeCaptureEnabledByDefault(goos string) bool {
	// Runtime collectors are distributed by the management platform only after
	// an administrator starts an explicit rollout. Terminals never ship with a
	// pre-enabled collector plugin.
	return false
}

func defaultRuntimeCaptureCgroupPath() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return "/sys/fs/cgroup/agenticguard.slice/adr"
}

type runtimeCaptureOptions struct {
	Enabled              bool
	RequireGatewayPolicy bool
	GatewayPolicyEnabled bool
	BinaryPath           string
	CollectorConfig      string
	WorkDirectory        string
	SupportDirectory     string
	TerminalID           string
	AppID                string
	TeamID               string
	BatchDuration        time.Duration
	CgroupPath           string
	TargetSyncInterval   time.Duration
	Remote               runtimecapture.Remote
	Targets              func() []telemetry.ProcessInfo
}

// runtimeCaptureControllerForMode prevents local controls and plugin
// endpoints from starting upload-backed runtime capture in standalone mode.
// An unavailable platform controller is left unchanged so the UI can continue
// reporting that runtime capture is unsupported rather than merely disabled.
func runtimeCaptureControllerForMode(
	controller runtimecapture.Controller,
	managementConfigured bool,
) runtimecapture.Controller {
	if controller == nil || managementConfigured ||
		controller.Snapshot().Collector == "unavailable" {
		return controller
	}
	return managementRequiredRuntimeCaptureController{Controller: controller}
}

type managementRequiredRuntimeCaptureController struct {
	runtimecapture.Controller
}

func (managementRequiredRuntimeCaptureController) Start(context.Context) {}

func (c managementRequiredRuntimeCaptureController) Stop() {
	c.Controller.Stop()
}

func (c managementRequiredRuntimeCaptureController) Snapshot() runtimecapture.Snapshot {
	snapshot := c.Controller.Snapshot()
	snapshot.Enabled = false
	snapshot.LocalEnabled = false
	snapshot.GatewayPolicyEnabled = false
	snapshot.GatewayPolicyRequired = false
	snapshot.Running = false
	snapshot.State = "disabled"
	snapshot.LastError = ""
	return snapshot
}

func (c managementRequiredRuntimeCaptureController) SetEnabled(enabled bool) error {
	if enabled {
		return runtimecapture.ErrManagementRequired
	}
	return c.Controller.SetEnabled(false)
}

func (c managementRequiredRuntimeCaptureController) SetGatewayPolicy(bool, bool) error {
	return c.Controller.SetGatewayPolicy(false, false)
}
