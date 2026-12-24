package upgrade

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupArtifactsRemovesCompletedJobs(t *testing.T) {
	stateDirectory := t.TempDir()
	statePath := filepath.Join(stateDirectory, "guard-state.json.upgrade.json")
	if err := WriteState(statePath, State{
		SchemaVersion: 1,
		JobID:         "upj-current",
		Status:        "succeeded",
		UpdatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	writeUpgradeArtifacts(t, stateDirectory, "upj-current")
	writeUpgradeArtifacts(t, stateDirectory, "upj-old")
	writeTestFile(t, filepath.Join(stateDirectory, "updates", ".download-stale"))

	if err := CleanupArtifacts(statePath); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"upj-current", "upj-old"} {
		assertPathAbsent(t, filepath.Join(stateDirectory, "upgrade-backups", job))
		assertPathAbsent(t, filepath.Join(stateDirectory, "updates", job+".zip"))
		assertPathAbsent(t, filepath.Join(stateDirectory, "updates", "upgrade-helper-"+job))
	}
	assertPathAbsent(t, filepath.Join(stateDirectory, "updates", ".download-stale"))
}

func TestCleanupArtifactsPreservesActiveAndFailedRecoveryState(t *testing.T) {
	for _, status := range []string{"applying", "rollback_failed"} {
		t.Run(status, func(t *testing.T) {
			stateDirectory := t.TempDir()
			statePath := filepath.Join(stateDirectory, "guard-state.json.upgrade.json")
			if err := WriteState(statePath, State{
				SchemaVersion: 1,
				JobID:         "upj-keep",
				Status:        status,
				UpdatedAt:     time.Now().UTC(),
			}); err != nil {
				t.Fatal(err)
			}
			writeUpgradeArtifacts(t, stateDirectory, "upj-keep")
			writeUpgradeArtifacts(t, stateDirectory, "upj-stale")

			if err := CleanupArtifacts(statePath); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{
				filepath.Join(stateDirectory, "upgrade-backups", "upj-keep"),
				filepath.Join(stateDirectory, "updates", "upj-keep.zip"),
				filepath.Join(stateDirectory, "updates", "upgrade-helper-upj-keep"),
			} {
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("protected artifact %s: %v", path, err)
				}
			}
			assertPathAbsent(t, filepath.Join(stateDirectory, "upgrade-backups", "upj-stale"))
			assertPathAbsent(t, filepath.Join(stateDirectory, "updates", "upj-stale.zip"))
			assertPathAbsent(t, filepath.Join(stateDirectory, "updates", "upgrade-helper-upj-stale"))
		})
	}
}

func TestStagedUpgradeHelperNameUsesWindowsExecutableSuffix(t *testing.T) {
	if got := stagedUpgradeHelperName("upj-test", "linux"); got != "upgrade-helper-upj-test" {
		t.Fatalf("linux helper name = %q", got)
	}
	if got := stagedUpgradeHelperName("upj-test", "windows"); got != "upgrade-helper-upj-test.exe" {
		t.Fatalf("windows helper name = %q", got)
	}
	if !updateArtifactBelongsToJob("upgrade-helper-upj-test.exe", "upj-test") {
		t.Fatal("Windows upgrade helper was not associated with its job")
	}
}

func writeUpgradeArtifacts(t *testing.T, stateDirectory, job string) {
	t.Helper()
	writeTestFile(t, filepath.Join(stateDirectory, "upgrade-backups", job, "0000"))
	writeTestFile(t, filepath.Join(stateDirectory, "updates", job+".zip"))
	writeTestFile(t, filepath.Join(stateDirectory, "updates", "upgrade-helper-"+job))
}

func writeTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertPathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("path %s remains: err=%v", path, err)
	}
}
