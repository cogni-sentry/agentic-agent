//go:build linux

package telemetry

import (
	"os"
	"os/exec"
	"testing"
)

func TestLiveProcessDescendantsFindsNewChildWithoutInventoryRefresh(t *testing.T) {
	command := exec.Command("sleep", "5")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	root := ProcessInfo{PID: os.Getpid(), Name: "test-root", AppID: "app", TeamID: "team"}
	descendants := liveProcessDescendants(map[int]ProcessInfo{root.PID: root})
	for _, process := range descendants {
		if process.PID == command.Process.Pid {
			if process.AppID != root.AppID || len(process.Ancestors) != 1 || process.Ancestors[0].PID != root.PID {
				t.Fatalf("descendant policy ancestry = %#v", process)
			}
			return
		}
	}
	t.Fatalf("child PID %d was not reconciled from /proc: %#v", command.Process.Pid, descendants)
}

func TestLiveProcessDescendantsPreserveAgenticGuardLineage(t *testing.T) {
	root := ProcessInfo{
		PID: 100, Name: "agent", AppID: "ai-agent", TeamID: "team",
		Executable: "/opt/agent/bin/agent",
	}
	children := map[int][]liveProcessNode{
		100: {
			{
				info: ProcessInfo{PID: 101, Name: "guard"},
				ppid: 100,
			},
			{
				info: ProcessInfo{PID: 102, Name: "adr"},
				ppid: 100,
			},
			{
				info: ProcessInfo{PID: 103, Name: "AgenticGuard"},
				ppid: 100,
			},
		},
		101: {{
			info: ProcessInfo{PID: 111, Name: "guard-helper"},
			ppid: 101,
		}},
		102: {{
			info: ProcessInfo{PID: 121, Name: "adr-helper"},
			ppid: 102,
		}},
		103: {{
			info: ProcessInfo{PID: 131, Name: "WebKitWebProcess"},
			ppid: 103,
		}},
	}
	executables := map[int]string{
		101: "/usr/local/agenticguard/bin/guard",
		102: "/usr/local/agenticguard/bin/adr",
		103: "/opt/agenticguard/desktop/AgenticGuard",
		111: "/usr/local/agenticguard/bin/guard-helper",
		121: "/usr/bin/adr-helper",
		131: "/usr/libexec/webkit2gtk/WebKitWebProcess",
	}
	descendants := liveProcessDescendantsFromTree(
		map[int]ProcessInfo{root.PID: root},
		children,
		func(pid int) string { return executables[pid] },
	)
	byPID := make(map[int]ProcessInfo, len(descendants))
	for _, process := range descendants {
		byPID[process.PID] = process
	}
	for _, pid := range []int{101, 102, 103, 111, 121, 131} {
		process, ok := byPID[pid]
		if !ok {
			t.Fatalf("descendant PID %d was not discovered: %#v", pid, descendants)
		}
		if !ProcessTreeContainsAgenticGuard(process) {
			t.Fatalf("AgenticGuard process or descendant was not excluded: %#v", process)
		}
	}
}
