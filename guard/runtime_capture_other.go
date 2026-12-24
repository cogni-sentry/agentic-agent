//go:build !linux && !windows

package main

import (
	"runtime"

	"agentic-agent/internal/runtimecapture"
)

func newRuntimeCaptureController(runtimeCaptureOptions) (runtimecapture.Controller, error) {
	return runtimecapture.UnavailableController{
		Platform: runtime.GOOS,
		Reason:   "runtime collection is delivered by management platform plugins; no collector is embedded in Guard",
	}, nil
}
