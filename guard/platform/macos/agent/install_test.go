//go:build darwin

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAndInstallLaunchAgent(t *testing.T) {
	data, err := RenderLaunchAgent(LaunchAgentConfig{
		Executable: "/usr/local/agenticguard/bin/guard",
		Arguments: []string{
			"run",
			"--app-id", "com.example.target&helper",
			"--state-file", "/Users/test/Library/Application Support/AgenticGuard/state.json",
		},
		StandardOutPath:  "/tmp/guard stdout.log",
		StandardErrPath:  "/tmp/guard stderr.log",
		WorkingDirectory: "/Users/test",
	})
	if err != nil {
		t.Fatalf("RenderLaunchAgent() error = %v", err)
	}
	text := string(data)
	if strings.Contains(text, "&helper") {
		t.Fatal("arguments were not XML escaped")
	}
	if !strings.Contains(text, "com.example.target&amp;helper") {
		t.Fatalf("escaped argument missing:\n%s", text)
	}
	if !strings.Contains(text, "<key>RunAtLoad</key>") || !strings.Contains(text, "<key>KeepAlive</key>") {
		t.Fatal("launch agent is missing RunAtLoad or KeepAlive")
	}
	if !strings.Contains(text, "<key>StandardErrorPath</key>") ||
		strings.Contains(text, "<key>StandardErrPath</key>") {
		t.Fatalf("launch agent stderr path key is invalid:\n%s", text)
	}

	directory := t.TempDir()
	path, err := InstallLaunchAgent(directory, "com.agenticguard.guard.plist", data, false)
	if err != nil {
		t.Fatalf("InstallLaunchAgent() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode = %o, want 644", info.Mode().Perm())
	}
	if _, err := InstallLaunchAgent(directory, filepath.Base(path), data, false); err == nil {
		t.Fatal("expected existing launch agent to be protected")
	}
	if _, err := InstallLaunchAgent(directory, filepath.Base(path), data, true); err != nil {
		t.Fatalf("force replace error = %v", err)
	}

	if _, err := exec.LookPath("plutil"); err == nil {
		command := exec.Command("plutil", "-lint", path)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint failed: %v: %s", err, output)
		}
	}
}

func TestRenderLaunchAgentCanWaitForDesktopStart(t *testing.T) {
	runAtLoad := false
	data, err := RenderLaunchAgent(LaunchAgentConfig{
		Executable: "/usr/local/bin/guard",
		RunAtLoad:  &runAtLoad,
	})
	if err != nil {
		t.Fatalf("RenderLaunchAgent() error = %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "<key>RunAtLoad</key>\n<false/>") {
		t.Fatal("launch agent must wait for the packaged desktop App")
	}
	if !strings.Contains(text, "<key>KeepAlive</key>") {
		t.Fatal("launch agent must retain crash recovery while the desktop App is open")
	}
}

func TestRenderLaunchAgentRejectsRelativeExecutable(t *testing.T) {
	if _, err := RenderLaunchAgent(LaunchAgentConfig{Executable: "guard"}); err == nil {
		t.Fatal("expected relative executable to fail")
	}
}
