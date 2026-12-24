//go:build linux

package main

import (
	"agentic-agent/internal/runtimecapture"
)

func newRuntimeCaptureController(runtimeCaptureOptions) (runtimecapture.Controller, error) {
	return runtimecapture.UnavailableController{
		Platform: "linux",
		Reason:   "runtime collection is delivered by management platform plugins; no collector is embedded in Guard",
	}, nil
}
