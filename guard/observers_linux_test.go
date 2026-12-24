//go:build linux

package main

import (
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestParseLinuxProcessStatus(t *testing.T) {
	parent, uid, state := parseLinuxProcessStatus(
		"Name:\tcodex\nState:\tS (sleeping)\nPPid:\t42\nUid:\t1000\t1000\t1000\t1000\n",
	)
	if parent != 42 || uid != 1000 || state != "S" {
		t.Fatalf("status = parent:%d uid:%d state:%q", parent, uid, state)
	}
}

func TestLinuxProcessAncestorsStopsAtCycles(t *testing.T) {
	records := map[int]linuxProcessRecord{
		1: {process: telemetry.ProcessInfo{PID: 1, Name: "root"}, parent: 2},
		2: {process: telemetry.ProcessInfo{PID: 2, Name: "child"}, parent: 1},
	}
	ancestors := linuxProcessAncestors(1, records, 8)
	if len(ancestors) != 2 || ancestors[0].PID != 1 || ancestors[1].PID != 2 {
		t.Fatalf("ancestors = %#v", ancestors)
	}
}
