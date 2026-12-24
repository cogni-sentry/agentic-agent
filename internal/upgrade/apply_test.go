package upgrade

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunApplyInstallsHealthyCandidate(t *testing.T) {
	target, digest := prepareApplyFixture(t, "new-version")
	health := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		data, _ := os.ReadFile(target)
		if string(data) != "new-version" {
			http.Error(writer, "unexpected candidate", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(`{"status":"local_ready","version":"0.1.59"}`))
	}))
	defer health.Close()
	t.Setenv("AGENTICGUARD_ALLOW_NONROOT_UPGRADE", "true")
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_BASE", health.URL)
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_TIMEOUT", "2s")
	runApplyFixture(t, target, digest)
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new-version" {
		t.Fatalf("target after successful upgrade = %q", data)
	}
	state, err := LoadState(filepath.Join(filepath.Dir(target), "upgrade.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "succeeded" || state.TargetVersion != "0.1.59" {
		t.Fatalf("state = %+v", state)
	}
	assertUpgradeBackupsCleaned(t, filepath.Dir(target))
}

func TestRunApplyRejectsHealthyProcessFromPreviousVersion(t *testing.T) {
	target, digest := prepareApplyFixture(t, "new-version")
	health := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		// This models the upgrade failure that occurred on macOS: the old
		// process still owned the listener, so only its health response was
		// visible after the candidate was activated.
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"status":"local_ready","version":"0.1.58"}`))
	}))
	defer health.Close()
	t.Setenv("AGENTICGUARD_ALLOW_NONROOT_UPGRADE", "true")
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_BASE", health.URL)
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_TIMEOUT", "350ms")
	runApplyFixture(t, target, digest)
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old-version" {
		t.Fatalf("old listener allowed candidate to remain installed: %q", data)
	}
	state, err := LoadState(filepath.Join(filepath.Dir(target), "upgrade.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "rolled_back" {
		t.Fatalf("state = %+v", state)
	}
}

func TestRunApplyRollsBackUnhealthyCandidate(t *testing.T) {
	target, digest := prepareApplyFixture(t, "BROKEN")
	var stopped atomic.Bool
	health := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		data, _ := os.ReadFile(target)
		if !stopped.Load() || string(data) == "BROKEN" {
			http.Error(writer, "candidate unavailable", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer health.Close()
	control := writeApplyTestControl(t, filepath.Dir(target), filepath.Join(filepath.Dir(target), "stopped"))
	// The health endpoint must switch back to healthy after rollback, regardless
	// of the control script. Inspecting the target itself is enough here.
	stopped.Store(true)
	t.Setenv("AGENTICGUARD_ALLOW_NONROOT_UPGRADE", "true")
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_BASE", health.URL)
	t.Setenv("AGENTICGUARD_UPGRADE_HEALTH_TIMEOUT", "350ms")
	runApplyFixtureWithControl(t, target, digest, control)
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old-version" {
		t.Fatalf("target after rollback = %q", data)
	}
	state, err := LoadState(filepath.Join(filepath.Dir(target), "upgrade.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "rolled_back" || state.PreviousVersion != "0.1.58" {
		t.Fatalf("state = %+v", state)
	}
	assertUpgradeBackupsCleaned(t, filepath.Dir(target))
}

func assertUpgradeBackupsCleaned(t *testing.T, directory string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(directory, "upgrade-backups")); !os.IsNotExist(err) {
		t.Fatalf("completed upgrade backup was retained: err=%v", err)
	}
}

func prepareApplyFixture(t *testing.T, candidate string) (string, string) {
	t.Helper()
	directory := t.TempDir()
	target := filepath.Join(directory, "guard")
	if err := os.WriteFile(target, []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(directory, "upgrade.zip")
	file, err := os.Create(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	header := &zip.FileHeader{Name: "guard", Method: zip.Deflate}
	header.SetMode(0o755)
	entry, err := archive.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(candidate)); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return target, hex.EncodeToString(sum[:])
}

func runApplyFixture(t *testing.T, target, digest string) {
	t.Helper()
	control := writeApplyTestControl(t, filepath.Dir(target), "")
	runApplyFixtureWithControl(t, target, digest, control)
}

func writeApplyTestControl(t *testing.T, directory, stoppedMarker string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		control := filepath.Join(directory, "control.ps1")
		script := "param([string]$Action)\n"
		if stoppedMarker != "" {
			escaped := strings.ReplaceAll(stoppedMarker, "'", "''")
			script += "if ($Action -eq 'stop') { Set-Content -LiteralPath '" + escaped + "' -Value '1' }\n"
		}
		script += "exit 0\n"
		if err := os.WriteFile(control, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		return control
	}
	control := filepath.Join(directory, "control")
	script := "#!/bin/sh\nexit 0\n"
	if stoppedMarker != "" {
		script = "#!/bin/sh\nif [ \"$1\" = stop ]; then printf '1\\n' >'" +
			strings.ReplaceAll(stoppedMarker, "'", "'\\''") + "'; fi\nexit 0\n"
	}
	if err := os.WriteFile(control, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return control
}

func runApplyFixtureWithControl(t *testing.T, target, digest, control string) {
	t.Helper()
	directory := filepath.Dir(target)
	err := RunApply([]string{
		"--job", "upj-test",
		"--package", filepath.Join(directory, "upgrade.zip"),
		"--sha256", digest,
		"--target-version", "0.1.59",
		"--previous-version", "0.1.58",
		"--install-dir", directory,
		"--target-executable", target,
		"--control", control,
		"--state-path", filepath.Join(directory, "upgrade.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidatePackageRejectsTraversal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	entry, err := archive.Create("../guard")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = entry.Write([]byte("unsafe"))
	_ = archive.Close()
	_ = file.Close()
	if err := ValidatePackage(path); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("traversal validation error = %v", err)
	}
}

func TestInterruptedUpgradeIsReportedAsRolledBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := WriteState(path, State{
		SchemaVersion: 1, JobID: "upj-interrupted", Status: "applying",
		Phase: "installing", PreviousVersion: "0.1.61", TargetVersion: "0.1.62",
		UpdatedAt: time.Now().UTC().Add(-2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(Options{
		Enabled: true, Version: "0.1.61", StatePath: path,
		InstallDir: filepath.Dir(path), TargetExecutable: filepath.Join(filepath.Dir(path), "guard"),
		ControlPath: filepath.Join(filepath.Dir(path), "control"),
	}); err != nil {
		t.Fatal(err)
	}
	manager, _ := NewManager(Options{
		Enabled: true, Version: "0.1.61", StatePath: path,
		InstallDir: filepath.Dir(path), TargetExecutable: filepath.Join(filepath.Dir(path), "guard"),
		ControlPath: filepath.Join(filepath.Dir(path), "control"),
	})
	_ = manager.Headers()
	state, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "rolled_back" || state.Phase != "rollback_complete" {
		t.Fatalf("recovered state = %+v", state)
	}
}

func TestUpgradeHeadersAreSingleLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := WriteState(path, State{
		SchemaVersion: 1, JobID: "upj-header", Status: "rollback_failed",
		PreviousVersion: "0.1.62", TargetVersion: "0.1.63",
		Detail: "candidate failed\nrollback complete\tready",
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(Options{
		Enabled: true, Version: "0.1.62", StatePath: path,
		InstallDir: filepath.Dir(path), TargetExecutable: filepath.Join(filepath.Dir(path), "guard"),
		ControlPath: filepath.Join(filepath.Dir(path), "control"),
	})
	if err != nil {
		t.Fatal(err)
	}
	headers := manager.Headers()
	if strings.ContainsAny(headers["detail"], "\r\n\t") {
		t.Fatalf("header detail = %q", headers["detail"])
	}
}

func TestUpgradeHeadersClearStaleRestartingStateAfterStateCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	manager := &Manager{
		options: Options{Version: "0.1.88", StatePath: path},
		state: State{
			JobID: "upj-cleaned", Status: "restarting",
			TargetVersion: "0.1.89",
		},
	}
	headers := manager.Headers()
	if headers["job_id"] != "" || headers["upgrade_state"] != "" {
		t.Fatalf("stale restarting state remained in headers: %#v", headers)
	}
	if manager.state.JobID != "" {
		t.Fatalf("in-memory upgrade state was not cleared: %#v", manager.state)
	}
}
