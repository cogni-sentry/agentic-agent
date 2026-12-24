package main

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"agentic-agent/internal/runtimecapture"
)

func TestRuntimeCaptureDefaultMatchesPlatformPolicy(t *testing.T) {
	for _, test := range []struct {
		goos string
		want bool
	}{
		{goos: "linux", want: false},
		{goos: "windows", want: false},
		{goos: "darwin", want: false},
	} {
		if got := runtimeCaptureEnabledByDefault(test.goos); got != test.want {
			t.Fatalf("runtimeCaptureEnabledByDefault(%q) = %v, want %v", test.goos, got, test.want)
		}
	}
	if got, want := defaultRuntimeCaptureEnabled(), runtimeCaptureEnabledByDefault(runtime.GOOS); got != want {
		t.Fatalf("defaultRuntimeCaptureEnabled() on %s = %v, want %v", runtime.GOOS, got, want)
	}
}

type runtimeCaptureControllerStub struct {
	snapshot     runtimecapture.Snapshot
	started      int
	stopped      int
	enabledCalls []bool
	policyCalls  [][2]bool
}

func (c *runtimeCaptureControllerStub) Start(context.Context) {
	c.started++
}

func (c *runtimeCaptureControllerStub) Stop() {
	c.stopped++
}

func (c *runtimeCaptureControllerStub) Snapshot() runtimecapture.Snapshot {
	return c.snapshot
}

func (c *runtimeCaptureControllerStub) SetEnabled(enabled bool) error {
	c.enabledCalls = append(c.enabledCalls, enabled)
	c.snapshot.Enabled = enabled
	c.snapshot.LocalEnabled = enabled
	c.snapshot.Running = enabled
	return nil
}

func (c *runtimeCaptureControllerStub) SetGatewayPolicy(enabled, required bool) error {
	c.policyCalls = append(c.policyCalls, [2]bool{enabled, required})
	return nil
}

func TestStandaloneModeCannotEnableRuntimeCapture(t *testing.T) {
	inner := &runtimeCaptureControllerStub{
		snapshot: runtimecapture.Snapshot{
			Collector: "adr", Platform: "linux",
			Enabled: true, LocalEnabled: true, Running: true, State: "collecting",
		},
	}
	controller := runtimeCaptureControllerForMode(inner, false)

	if err := controller.SetEnabled(true); !errors.Is(err, runtimecapture.ErrManagementRequired) {
		t.Fatalf("SetEnabled(true) error = %v", err)
	}
	if len(inner.enabledCalls) != 0 {
		t.Fatalf("standalone runtime capture delegated enable: %#v", inner.enabledCalls)
	}

	controller.Start(context.Background())
	if inner.started != 0 {
		t.Fatal("standalone runtime capture delegated Start")
	}
	if err := controller.SetGatewayPolicy(true, true); err != nil {
		t.Fatal(err)
	}
	if len(inner.policyCalls) != 1 ||
		inner.policyCalls[0] != [2]bool{false, false} {
		t.Fatalf("standalone gateway policy calls = %#v", inner.policyCalls)
	}
	snapshot := controller.Snapshot()
	if snapshot.Enabled || snapshot.LocalEnabled || snapshot.Running ||
		snapshot.State != "disabled" || snapshot.LastError != "" {
		t.Fatalf("standalone runtime capture snapshot = %#v", snapshot)
	}

	if err := controller.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	controller.Stop()
	if len(inner.enabledCalls) != 1 || inner.enabledCalls[0] {
		t.Fatalf("disable calls = %#v", inner.enabledCalls)
	}
	if inner.stopped != 1 {
		t.Fatalf("stop calls = %d, want 1", inner.stopped)
	}
}

func TestConfiguredManagementAllowsRuntimeCapture(t *testing.T) {
	inner := &runtimeCaptureControllerStub{
		snapshot: runtimecapture.Snapshot{Collector: "adr", State: "disabled"},
	}
	controller := runtimeCaptureControllerForMode(inner, true)
	if controller != inner {
		t.Fatal("configured management mode unexpectedly wrapped runtime capture")
	}
}

func TestUnavailableRuntimeCaptureRemainsUnavailable(t *testing.T) {
	inner := &runtimeCaptureControllerStub{
		snapshot: runtimecapture.Snapshot{
			Collector: "unavailable", State: "unavailable",
		},
	}
	controller := runtimeCaptureControllerForMode(inner, false)
	if controller != inner {
		t.Fatal("unavailable collector was wrapped as management-disabled")
	}
}
