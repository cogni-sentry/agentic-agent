package appwatch

import (
	"errors"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestWatcherRecordsApplications(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	logged := 0
	watcher := &Watcher{
		Interval: time.Hour,
		Refresh:  time.Minute,
		Store:    store,
		Logf:     func(string, ...any) { logged++ },
		Source: func() ([]telemetry.ProcessInfo, error) {
			return []telemetry.ProcessInfo{
				{PID: 7, Name: "app", Executable: `C:\App\app.exe`},
				{PID: 8, Name: "helper", Executable: `C:\App\helper.exe`},
			}, nil
		},
	}
	watcher.scan()
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.Processes) != 2 {
		t.Fatalf("processes = %#v", snapshot.Processes)
	}
	for _, summary := range snapshot.Processes {
		if !summary.Observed {
			t.Fatalf("process was not marked observed: %#v", summary)
		}
	}
	if logged != 0 {
		t.Fatalf("unexpected log entries: %d", logged)
	}
	if current := store.CurrentProcesses(); len(current) != 2 {
		t.Fatalf("current process snapshot = %#v", current)
	}
}

func TestWatcherReplacesRunningSnapshotOnEveryScan(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	applications := []telemetry.ProcessInfo{
		{PID: 7, Name: "app", Executable: `C:\App\app.exe`},
		{PID: 8, Name: "exited", Executable: `C:\App\exited.exe`},
	}
	watcher := &Watcher{
		Store: store,
		Source: func() ([]telemetry.ProcessInfo, error) {
			return applications, nil
		},
	}
	watcher.scan()
	applications = []telemetry.ProcessInfo{
		{PID: 9, Name: "app", Executable: `C:\App\app.exe`},
	}
	watcher.scan()
	current := store.CurrentProcesses()
	if len(current) != 1 || current[0].PID != 9 {
		t.Fatalf("replaced process snapshot = %#v", current)
	}
}

func TestWatcherLogsAndSwallowsSourceErrors(t *testing.T) {
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	var messages []string
	watcher := &Watcher{
		Store: store,
		Logf: func(format string, arguments ...any) {
			messages = append(messages, format)
		},
		Source: func() ([]telemetry.ProcessInfo, error) {
			return nil, errors.New("access denied")
		},
	}
	watcher.scan()
	if len(messages) != 1 {
		t.Fatalf("log messages = %#v", messages)
	}
	if snapshot := store.Snapshot(telemetry.ResourceSnapshot{}); len(snapshot.Processes) != 0 {
		t.Fatalf("processes recorded after a failed scan: %#v", snapshot.Processes)
	}
}

func TestWatcherWithoutSourceIsInert(t *testing.T) {
	watcher := &Watcher{}
	watcher.scan()
}
