package upgrade

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type applyOptions struct {
	JobID             string
	PackagePath       string
	SHA256            string
	TargetVersion     string
	PreviousVersion   string
	InstallDir        string
	TargetExecutable  string
	ControlPath       string
	StatePath         string
	GatewayAddress    string
	GatewayServerName string
	CAFile            string
	ClientCert        string
	ClientKey         string
}

type backupEntry struct {
	Target  string      `json:"target"`
	Backup  string      `json:"backup,omitempty"`
	Existed bool        `json:"existed"`
	Mode    os.FileMode `json:"mode"`
}

func RunApply(arguments []string) error {
	var options applyOptions
	flags := flag.NewFlagSet("guard upgrade apply", flag.ContinueOnError)
	flags.StringVar(&options.JobID, "job", "", "upgrade job ID")
	flags.StringVar(&options.PackagePath, "package", "", "verified upgrade package")
	flags.StringVar(&options.SHA256, "sha256", "", "package SHA-256")
	flags.StringVar(&options.TargetVersion, "target-version", "", "target software version")
	flags.StringVar(&options.PreviousVersion, "previous-version", "", "currently running software version")
	flags.StringVar(&options.InstallDir, "install-dir", "", "installed software root")
	flags.StringVar(&options.TargetExecutable, "target-executable", "", "running Guard executable")
	flags.StringVar(&options.ControlPath, "control", "", "lifecycle controller")
	flags.StringVar(&options.StatePath, "state-path", "", "durable upgrade state")
	flags.StringVar(&options.GatewayAddress, "gateway", "", "gateway host:port")
	flags.StringVar(&options.GatewayServerName, "gateway-server-name", "", "gateway TLS server name")
	flags.StringVar(&options.CAFile, "gateway-ca", "", "gateway transport CA")
	flags.StringVar(&options.ClientCert, "client-cert", "", "terminal mTLS certificate")
	flags.StringVar(&options.ClientKey, "client-key", "", "terminal mTLS private key")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if os.Geteuid() != 0 && runtime.GOOS != "windows" &&
		os.Getenv("AGENTICGUARD_ALLOW_NONROOT_UPGRADE") != "true" {
		return errors.New("Guard software upgrade requires root")
	}
	if strings.TrimSpace(options.JobID) == "" || strings.TrimSpace(options.PackagePath) == "" ||
		strings.TrimSpace(options.InstallDir) == "" || strings.TrimSpace(options.TargetExecutable) == "" ||
		strings.TrimSpace(options.ControlPath) == "" || strings.TrimSpace(options.StatePath) == "" ||
		strings.TrimSpace(options.TargetVersion) == "" {
		return errors.New("upgrade apply is missing required arguments")
	}
	defer func() {
		// Terminal states are safe to clean immediately. Active and
		// rollback_failed states are preserved by CleanupArtifacts.
		_ = CleanupArtifacts(options.StatePath)
	}()
	if err := verifyPackage(options.PackagePath, options.SHA256); err != nil {
		return err
	}
	state := State{
		SchemaVersion: 1, JobID: options.JobID, Status: "applying", Phase: "backup",
		PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
		Detail: "verifying installed files and preparing rollback", UpdatedAt: time.Now().UTC(),
	}
	if err := WriteState(options.StatePath, state); err != nil {
		return err
	}
	backupDirectory := filepath.Join(filepath.Dir(options.StatePath), "upgrade-backups", safeFilename(options.JobID))
	backups, err := backupAndStage(options, backupDirectory)
	if err != nil {
		_ = WriteState(options.StatePath, State{
			SchemaVersion: 1, JobID: options.JobID, Status: "failed", Phase: "staging_failed",
			PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
			Detail: truncate(err.Error(), 1000), UpdatedAt: time.Now().UTC(),
		})
		return err
	}
	state.Status = "applying"
	state.Phase = "installing"
	state.Detail = "stopping Guard and activating candidate files"
	state.UpdatedAt = time.Now().UTC()
	_ = WriteState(options.StatePath, state)
	if err := runControl(options.ControlPath, "stop"); err != nil {
		rollbackError := restoreBackups(backups)
		startError := runControl(options.ControlPath, "start")
		status := "rolled_back"
		phase := "rollback_complete"
		if rollbackError != nil || startError != nil {
			status = "rollback_failed"
			phase = "rollback_failed"
		}
		_ = WriteState(options.StatePath, State{
			SchemaVersion: 1, JobID: options.JobID, Status: status, Phase: phase,
			PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
			Detail:    truncate(fmt.Sprintf("stop for upgrade failed: %v; rollback=%v; start=%v", err, rollbackError, startError), 1000),
			UpdatedAt: time.Now().UTC(),
		})
		return fmt.Errorf("stop Guard for upgrade: %w (rollback=%v; start=%v)", err, rollbackError, startError)
	}
	if err := activateStaged(backups); err != nil {
		rollbackError := restoreBackups(backups)
		startError := runControl(options.ControlPath, "start")
		_ = WriteState(options.StatePath, State{
			SchemaVersion: 1, JobID: options.JobID, Status: "rolled_back", Phase: "rollback_complete",
			PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
			Detail:    truncate(fmt.Sprintf("activation failed: %v; rollback=%v; start=%v", err, rollbackError, startError), 1000),
			UpdatedAt: time.Now().UTC(),
		})
		if startError != nil {
			return fmt.Errorf("activate candidate: %w; rollback=%v; restore start=%v", err, rollbackError, startError)
		}
		return nil
	}
	state.Status = "restarting"
	state.Phase = "health_check"
	state.Detail = "starting candidate and waiting for capture readiness"
	state.UpdatedAt = time.Now().UTC()
	_ = WriteState(options.StatePath, state)
	checkErr := startAndVerify(options)
	if checkErr == nil {
		return WriteState(options.StatePath, State{
			SchemaVersion: 1, JobID: options.JobID, Status: "succeeded", Phase: "verified",
			PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
			Detail:    "candidate passed liveness, readiness and gateway mTLS checks",
			UpdatedAt: time.Now().UTC(),
		})
	}
	state.Status = "rollback_running"
	state.Phase = "rollback"
	state.Detail = truncate("candidate health failed: "+checkErr.Error(), 1000)
	state.UpdatedAt = time.Now().UTC()
	_ = WriteState(options.StatePath, state)
	_ = runControl(options.ControlPath, "stop")
	rollbackError := restoreBackups(backups)
	startError := runControl(options.ControlPath, "start")
	verifyError := error(nil)
	if startError == nil {
		verifyError = waitForHealth(60*time.Second, "")
	}
	status := "rolled_back"
	phase := "rollback_complete"
	detail := fmt.Sprintf("candidate failed: %v; rollback=%v; start=%v", checkErr, rollbackError, startError)
	if rollbackError != nil || startError != nil || verifyError != nil {
		status = "rollback_failed"
		phase = "rollback_failed"
		detail = fmt.Sprintf(
			"candidate failed: %v; rollback=%v; start=%v; verify=%v",
			checkErr, rollbackError, startError, verifyError,
		)
	}
	return WriteState(options.StatePath, State{
		SchemaVersion: 1, JobID: options.JobID, Status: status, Phase: phase,
		PreviousVersion: options.PreviousVersion, TargetVersion: options.TargetVersion,
		Detail: truncate(detail, 1000), UpdatedAt: time.Now().UTC(),
	})
}

func verifyPackage(path, expected string) error {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if len(expected) != 64 {
		return errors.New("package SHA-256 is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxPackageBytes+1)); err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expected) {
		return errors.New("package SHA-256 verification failed")
	}
	return ValidatePackage(path)
}

func backupAndStage(options applyOptions, backupDirectory string) ([]backupEntry, error) {
	entries, err := packageEntries(options.PackagePath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(backupDirectory, 0o700); err != nil {
		return nil, err
	}
	reader, err := zip.OpenReader(options.PackagePath)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	files := make(map[string]*zip.File, len(reader.File))
	for _, file := range reader.File {
		files[strings.TrimPrefix(file.Name, "./")] = file
	}
	backups := make([]backupEntry, 0, len(entries))
	for _, entry := range entries {
		target := packageTarget(options.InstallDir, options.TargetExecutable, entry.Name)
		if target == "" || !pathWithin(options.InstallDir, target) {
			return nil, fmt.Errorf("package target escapes install directory: %s", entry.Name)
		}
		backup := backupEntry{Target: target}
		if info, statErr := os.Stat(target); statErr == nil {
			backup.Existed = true
			backup.Mode = info.Mode().Perm()
			backup.Backup = filepath.Join(backupDirectory, fmt.Sprintf("%04d", len(backups)))
			if err := copyFile(target, backup.Backup, info.Mode().Perm()); err != nil {
				return nil, fmt.Errorf("backup %s: %w", target, err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
		backups = append(backups, backup)
		if file := files[entry.Name]; file != nil && !file.FileInfo().IsDir() {
			if err := extractEntry(file, target, entry.Mode); err != nil {
				return nil, err
			}
		}
	}
	data, err := json.MarshalIndent(backups, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(backupDirectory, "manifest.json"), data, 0o600); err != nil {
		return nil, err
	}
	return backups, nil
}

func packageTarget(installDir, executable, name string) string {
	if name == "guard" {
		return executable
	}
	if strings.HasPrefix(name, "payload/") {
		return filepath.Join(installDir, filepath.FromSlash(strings.TrimPrefix(name, "payload/")))
	}
	return ""
}

func pathWithin(root, target string) bool {
	rootAbsolute, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	targetAbsolute, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbsolute, targetAbsolute)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func extractEntry(file *zip.File, target string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	source, err := file.Open()
	if err != nil {
		return err
	}
	defer source.Close()
	staged := target + ".upgrade-stage-" + safeFilename(filepath.Base(target))
	output, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(output, io.LimitReader(source, maxPackageBytes+1)); err != nil {
		_ = output.Close()
		_ = os.Remove(staged)
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		_ = os.Remove(staged)
		return err
	}
	if err := output.Close(); err != nil {
		_ = os.Remove(staged)
		return err
	}
	permissions := mode.Perm()
	if permissions == 0 {
		permissions = 0o644
	}
	return os.Chmod(staged, permissions)
}

func activateStaged(backups []backupEntry) error {
	for _, entry := range backups {
		staged := entry.Target + ".upgrade-stage-" + safeFilename(filepath.Base(entry.Target))
		if _, err := os.Stat(staged); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Rename(staged, entry.Target); err != nil {
			return fmt.Errorf("activate %s: %w", entry.Target, err)
		}
	}
	return nil
}

func restoreBackups(backups []backupEntry) error {
	var result error
	for _, entry := range backups {
		_ = os.Remove(entry.Target + ".upgrade-stage-" + safeFilename(filepath.Base(entry.Target)))
		if entry.Existed {
			if err := copyFile(entry.Backup, entry.Target, entry.Mode); err != nil {
				result = errors.Join(result, fmt.Errorf("restore %s: %w", entry.Target, err))
			}
		} else if err := os.Remove(entry.Target); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, fmt.Errorf("remove new file %s: %w", entry.Target, err))
		}
	}
	return result
}

func copyFile(source, target string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), ".upgrade-copy-*")
	if err != nil {
		return err
	}
	path := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(path)
	}()
	if _, err := io.Copy(temporary, input); err != nil {
		return err
	}
	if err := temporary.Chmod(mode.Perm()); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(path, target)
}

func runControl(control string, action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, control, action)
	if runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(control), ".ps1") {
		command = exec.CommandContext(
			ctx,
			"powershell.exe",
			"-NoProfile",
			"-NonInteractive",
			"-ExecutionPolicy",
			"Bypass",
			"-File",
			control,
			action,
		)
	}
	if filepath.Base(control) == "systemctl" {
		unit := strings.TrimSpace(os.Getenv("AGENTICGUARD_SYSTEMD_UNIT"))
		if unit == "" {
			unit = "agenticguard-guard.service"
		}
		command = exec.CommandContext(ctx, control, action, unit)
	}
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", action, err, truncate(string(output), 800))
	}
	return nil
}

func startAndVerify(options applyOptions) error {
	if err := runControl(options.ControlPath, "start"); err != nil {
		return err
	}
	if err := waitForHealth(
		60*time.Second,
		strings.TrimSpace(options.TargetVersion),
	); err != nil {
		return err
	}
	if options.GatewayAddress != "" && options.CAFile != "" &&
		options.ClientCert != "" && options.ClientKey != "" {
		arguments := []string{
			"gateway-check",
			"--gateway", options.GatewayAddress,
			"--gateway-ca", options.CAFile,
			"--client-cert", options.ClientCert,
			"--client-key", options.ClientKey,
			"--timeout", "10s",
		}
		if options.GatewayServerName != "" {
			arguments = append(arguments, "--server-name", options.GatewayServerName)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, options.TargetExecutable, arguments...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("gateway mTLS verification failed: %w: %s", err, truncate(string(output), 800))
		}
	}
	return nil
}

func waitForHealth(timeout time.Duration, expectedVersion string) error {
	if configured := strings.TrimSpace(os.Getenv("AGENTICGUARD_UPGRADE_HEALTH_TIMEOUT")); configured != "" {
		if value, err := time.ParseDuration(configured); err == nil && value > 0 {
			timeout = value
		}
	}
	base := strings.TrimSuffix(strings.TrimSpace(os.Getenv("AGENTICGUARD_UPGRADE_HEALTH_BASE")), "/")
	if base == "" {
		base = "http://127.0.0.1:18080"
	}
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(timeout)
	var lastError error
	expectedVersion = strings.TrimSpace(expectedVersion)
	for time.Now().Before(deadline) {
		for _, endpoint := range []string{
			base + "/livez",
			base + "/healthz",
		} {
			response, err := client.Get(endpoint)
			if err != nil {
				lastError = err
				break
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				lastError = fmt.Errorf("%s status %d", endpoint, response.StatusCode)
				break
			}
			if readErr != nil {
				lastError = fmt.Errorf("read %s health response: %w", endpoint, readErr)
				break
			}
			if expectedVersion != "" {
				var health struct {
					Version string `json:"version"`
				}
				if err := json.Unmarshal(body, &health); err != nil {
					lastError = fmt.Errorf(
						"decode %s health response: %w", endpoint, err,
					)
					break
				}
				actualVersion := strings.TrimSpace(health.Version)
				if actualVersion != expectedVersion {
					if actualVersion == "" {
						actualVersion = "unknown"
					}
					lastError = fmt.Errorf(
						"%s running version %q, expected %q",
						endpoint, actualVersion, expectedVersion,
					)
					break
				}
			}
			lastError = nil
		}
		if lastError == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	if lastError == nil {
		lastError = errors.New("health check timed out")
	}
	return lastError
}
