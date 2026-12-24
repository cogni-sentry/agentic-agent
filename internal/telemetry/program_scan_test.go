package telemetry

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestProgramScanLifecycle checks that history, restarts and PID reuse cannot populate live rows.
func TestProgramScanLifecycle(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS bundle metadata is read by plutil")
	}
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	load := func() *Store {
		t.Helper()
		s := NewStore(1, time.Now(), "", "", "", "", nil)
		if err := s.AttachSQLite(db); err != nil {
			t.Fatal(err)
		}
		return s
	}
	store := load()
	contents := filepath.Join(t.TempDir(), "ChatGPT.app", "Contents")
	if err := os.MkdirAll(contents, 0755); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`<plist version="1.0"><dict><key>CFBundleExecutable</key><string>DesktopMain</string></dict></plist>`)
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), manifest, 0644); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(contents, "MacOS", "DesktopMain")
	cli := filepath.Join(contents, "Resources", "codex-cli", "CodexCLI.app", "Contents", "MacOS", "codex")
	crashpad := filepath.Join(contents, "MacOS", "browser_crashpad_handler")
	historical := ProcessInfo{PID: 5189, Name: "/Applications/Ch", Executable: cli}
	store.ObserveProcess(historical)
	store.Begin(BeginOptions{ID: "old", Process: historical})
	store.End("old", EndOptions{State: "closed", ResponseBytes: 42})
	first := time.Now().UTC()
	check := func(wantState string, wantSeen time.Time, pids ...int) {
		t.Helper()
		snapshot := store.Snapshot(ResourceSnapshot{})
		if len(snapshot.Processes) != 1 || len(snapshot.Sessions) != 1 {
			t.Fatalf("rows=%d sessions=%d", len(snapshot.Processes), len(snapshot.Sessions))
		}
		row := snapshot.Processes[0]
		var firstPID int
		if len(pids) > 0 {
			firstPID = pids[0]
		}
		if !slices.Equal(row.PIDs, pids) || row.PID != firstPID {
			t.Fatalf("PID=%d PIDs=%v, want %v", row.PID, row.PIDs, pids)
		}
		if len(pids) > 0 && !slices.Equal(row.MainPIDs, []int{101}) || len(pids) == 0 && len(row.MainPIDs) != 0 {
			t.Fatalf("unexpected main PIDs: %v", row.MainPIDs)
		}
		if row.Name != "ChatGPT" || row.TotalFlows != 1 || row.ResponseBytes != 42 {
			t.Fatalf("unexpected row: %+v", row)
		}
		if (row.Running == nil) != (wantState == "pending") || row.Running != nil && *row.Running != (wantState == "running") {
			t.Fatalf("running=%v, want %s", row.Running, wantState)
		}
		if row.LastSeen == nil && !wantSeen.IsZero() || row.LastSeen != nil && !row.LastSeen.Equal(wantSeen) {
			t.Fatalf("last seen=%v, want %v", row.LastSeen, wantSeen)
		}
		session := snapshot.Sessions[0]
		if session.Process.PID != 5189 || session.Process.Name != "/Applications/Ch" || session.State != "closed" {
			t.Fatalf("history changed: %+v", session)
		}
	}
	check("pending", time.Time{})
	paths := map[int]string{101: main, 102: "/bin/sh", 103: cli, 104: crashpad}
	parents := map[int]int{101: 1, 102: 101, 103: 102, 104: 1}
	store.RecordProgramScan(paths, parents, first)
	check("running", first, 101, 102, 103)
	second := first.Add(15 * time.Second)
	parents[102] = 1
	store.RecordProgramScan(paths, parents, second)
	check("running", second, 101)
	store.RecordProgramScan(nil, nil, second.Add(time.Second))
	check("running", second, 101)
	paths[101] = "/usr/bin/other"
	store.RecordProgramScan(paths, parents, second.Add(15*time.Second))
	check("stopped", second)
	store = load()
	check("pending", second)
	store.RecordProgramScan(map[int]string{}, nil, second.Add(time.Minute))
	check("stopped", second)
}

// TestAppProcessTrees verifies membership across unknown images, multiple app instances and broken links.
func TestAppProcessTrees(t *testing.T) {
	const app = "/Applications/ChatGPT.app"
	main := app + "/Contents/MacOS/Desktop"
	helper := app + "/Contents/MacOS/browser_crashpad_handler"
	paths := map[int]string{
		9: main, 11: main, 12: helper, 14: "/usr/bin/tool", 15: helper,
		21: main, 22: helper, 30: helper, 31: helper, 32: helper,
	}
	parents := map[int]int{
		9: 12, 11: 901, 12: 11, 13: 12, 14: 13, 15: 1,
		21: 1, 22: 21, 30: 900, 31: 32, 32: 31,
	}
	scan := programScan{instances: make(map[string][]int), names: make(map[string][]string)}
	scan.groupLiveProcesses(paths, parents, func(string) string { return main })
	if got := scan.mainPIDs[app]; !slices.Equal(got, []int{11, 21}) {
		t.Fatalf("main PIDs = %v", got)
	}
	if got := scan.instances[app]; !slices.Equal(got, []int{9, 11, 12, 13, 14, 21, 22}) {
		t.Fatalf("app PIDs = %v", got)
	}
	if got := scan.names[app]; !slices.Equal(got, []string{"Desktop", "browser_crashpad_handler", "tool"}) {
		t.Fatalf("app names = %v", got)
	}
}
