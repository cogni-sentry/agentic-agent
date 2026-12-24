package upgrade

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxPackageBytes = int64(2 << 30)

type Manifest struct {
	JobID        string    `json:"job_id"`
	PackageID    string    `json:"package_id"`
	Version      string    `json:"version"`
	Filename     string    `json:"filename"`
	SizeBytes    int64     `json:"size_bytes"`
	SHA256       string    `json:"sha256"`
	DownloadPath string    `json:"download_path"`
	ReportPath   string    `json:"report_path"`
	FromVersion  string    `json:"from_version,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`
}

type State struct {
	SchemaVersion   int       `json:"schema_version"`
	JobID           string    `json:"job_id"`
	Status          string    `json:"status"`
	Phase           string    `json:"phase"`
	PreviousVersion string    `json:"previous_version,omitempty"`
	TargetVersion   string    `json:"target_version"`
	Detail          string    `json:"detail,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type Options struct {
	Enabled           bool
	Version           string
	TerminalID        string
	StatePath         string
	InstallDir        string
	TargetExecutable  string
	ControlPath       string
	GatewayAddress    string
	GatewayServerName string
	CAFile            string
	ClientCert        string
	ClientKey         string
}

type Manager struct {
	options Options
	mu      sync.Mutex
	active  string
	state   State
}

func NewManager(options Options) (*Manager, error) {
	options.Version = strings.TrimSpace(options.Version)
	options.StatePath = strings.TrimSpace(options.StatePath)
	options.InstallDir = strings.TrimSpace(options.InstallDir)
	options.TargetExecutable = strings.TrimSpace(options.TargetExecutable)
	options.ControlPath = strings.TrimSpace(options.ControlPath)
	if options.StatePath != "" {
		if err := CleanupArtifacts(options.StatePath); err != nil {
			log.Printf("cleanup upgrade artifacts: %v", err)
		}
	}
	if !options.Enabled {
		return &Manager{options: options}, nil
	}
	if options.StatePath == "" || options.InstallDir == "" ||
		options.TargetExecutable == "" || options.ControlPath == "" {
		return nil, errors.New("upgrade state, install directory, target executable and lifecycle control are required")
	}
	manager := &Manager{options: options}
	state, err := LoadState(options.StatePath)
	if err != nil {
		return nil, err
	}
	manager.state = state
	return manager, nil
}

func upgradeInterruptedAtPreviousVersion(version string, state State, now time.Time) bool {
	version = strings.TrimSpace(version)
	if version == "" || state.JobID == "" || version != strings.TrimSpace(state.PreviousVersion) {
		return false
	}
	if state.UpdatedAt.IsZero() || now.Sub(state.UpdatedAt) < 60*time.Second {
		return false
	}
	switch state.Status {
	case "applying", "restarting", "rollback_running":
		return strings.TrimSpace(state.TargetVersion) != version
	default:
		return false
	}
}

func (m *Manager) Headers() map[string]string {
	if m == nil {
		return nil
	}
	state, err := LoadState(m.options.StatePath)
	if err == nil && state.JobID != "" {
		if upgradeInterruptedAtPreviousVersion(m.options.Version, state, time.Now().UTC()) {
			state.Status = "rolled_back"
			state.Phase = "rollback_complete"
			state.Detail = "upgrade helper was interrupted; previous Guard version is running"
			state.UpdatedAt = time.Now().UTC()
			_ = WriteState(m.options.StatePath, state)
			if err := CleanupArtifacts(m.options.StatePath); err != nil {
				log.Printf("cleanup interrupted upgrade artifacts: %v", err)
			}
		}
		m.mu.Lock()
		m.state = state
		m.mu.Unlock()
	} else if err == nil && state.JobID == "" {
		// The validated helper removes its terminal state file after the
		// replacement process has started. A surviving process that loaded
		// "restarting" before that cleanup must not keep advertising the stale
		// in-flight phase forever.
		m.mu.Lock()
		if m.state.JobID != "" && m.state.Status == "restarting" {
			m.state = State{}
		}
		m.mu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := map[string]string{
		"version":  m.options.Version,
		"platform": runtime.GOOS,
		"arch":     runtime.GOARCH,
	}
	if m.state.JobID != "" {
		result["job_id"] = safeHeaderValue(m.state.JobID, 200)
		result["upgrade_state"] = safeHeaderValue(m.state.Status, 80)
		result["previous_version"] = safeHeaderValue(m.state.PreviousVersion, 120)
		result["detail"] = safeHeaderValue(m.state.Detail, 800)
	}
	return result
}

func safeHeaderValue(value string, limit int) string {
	value = strings.Map(func(character rune) rune {
		switch character {
		case '\r', '\n', '\t':
			return ' '
		default:
			if character < 0x20 || character == 0x7f {
				return -1
			}
			return character
		}
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	return truncate(value, limit)
}

func (m *Manager) Observe(ctx context.Context, client *http.Client, baseURL string, update *Manifest) {
	if m == nil || !m.options.Enabled || client == nil || update == nil ||
		strings.TrimSpace(update.JobID) == "" {
		return
	}
	m.mu.Lock()
	if m.active != "" {
		m.mu.Unlock()
		return
	}
	if m.state.JobID == update.JobID {
		switch m.state.Status {
		case "downloading", "verifying", "staging", "restarting", "candidate_running",
			"succeeded", "rolled_back", "failed", "rollback_failed":
			m.mu.Unlock()
			return
		}
	}
	m.active = update.JobID
	m.mu.Unlock()
	go func() {
		// Heartbeat probes use a short request-scoped context. The package
		// download and staging work must outlive that probe, otherwise every
		// upgrade is canceled immediately after the health response returns.
		downloadContext, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		defer func() {
			m.mu.Lock()
			m.active = ""
			m.mu.Unlock()
		}()
		if err := m.downloadAndSchedule(downloadContext, client, baseURL, *update); err != nil {
			_ = m.writeState(State{
				SchemaVersion: 1, JobID: update.JobID, Status: "failed", Phase: "failed",
				PreviousVersion: m.options.Version, TargetVersion: update.Version,
				Detail: truncate(err.Error(), 1000), UpdatedAt: time.Now().UTC(),
			})
		}
	}()
}

func (m *Manager) downloadAndSchedule(ctx context.Context, client *http.Client, baseURL string, update Manifest) error {
	if update.SizeBytes <= 0 || update.SizeBytes > maxPackageBytes {
		return errors.New("upgrade package size is invalid")
	}
	if len(strings.TrimSpace(update.SHA256)) != 64 {
		return errors.New("upgrade package SHA-256 is invalid")
	}
	if !strings.HasPrefix(update.DownloadPath, "/") || !strings.HasPrefix(update.ReportPath, "/") {
		return errors.New("upgrade transport paths are invalid")
	}
	if err := m.writeState(State{
		SchemaVersion: 1, JobID: update.JobID, Status: "downloading", Phase: "downloading",
		PreviousVersion: m.options.Version, TargetVersion: update.Version,
		Detail: "download started over mTLS", UpdatedAt: time.Now().UTC(),
	}); err != nil {
		return err
	}
	_ = m.report(ctx, client, baseURL, update, "downloading", "download started")
	directory := filepath.Join(filepath.Dir(m.options.StatePath), "updates")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	target := filepath.Join(directory, safeFilename(update.JobID)+".zip")
	temporary, err := os.CreateTemp(directory, ".download-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, resolveURL(baseURL, update.DownloadPath), nil)
	if err != nil {
		return err
	}
	if m.options.TerminalID != "" {
		request.Header.Set("X-AgenticGuard-Terminal-ID", m.options.TerminalID)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download upgrade package: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return fmt.Errorf("download upgrade package status %d", response.StatusCode)
	}
	hash := sha256.New()
	limited := io.LimitReader(response.Body, update.SizeBytes+1)
	size, err := io.Copy(io.MultiWriter(temporary, hash), limited)
	if err != nil {
		return err
	}
	if size != update.SizeBytes {
		return fmt.Errorf("upgrade package size %d does not match expected %d", size, update.SizeBytes)
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(digest, update.SHA256) {
		return errors.New("upgrade package SHA-256 verification failed")
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		return err
	}
	_ = m.writeState(State{
		SchemaVersion: 1, JobID: update.JobID, Status: "verifying", Phase: "verified",
		PreviousVersion: m.options.Version, TargetVersion: update.Version,
		Detail: "SHA-256 and size verified", UpdatedAt: time.Now().UTC(),
	})
	_ = m.report(ctx, client, baseURL, update, "verifying", "SHA-256 and size verified")
	if err := ValidatePackage(target); err != nil {
		return fmt.Errorf("validate upgrade package: %w", err)
	}
	helper := filepath.Join(
		directory,
		stagedUpgradeHelperName(update.JobID, runtime.GOOS),
	)
	if err := copyExecutable(m.options.TargetExecutable, helper); err != nil {
		return fmt.Errorf("stage detached upgrade helper: %w", err)
	}
	arguments := []string{
		"upgrade", "apply",
		"--job", update.JobID,
		"--package", target,
		"--sha256", update.SHA256,
		"--target-version", update.Version,
		"--previous-version", m.options.Version,
		"--install-dir", m.options.InstallDir,
		"--target-executable", m.options.TargetExecutable,
		"--control", m.options.ControlPath,
		"--state-path", m.options.StatePath,
	}
	if m.options.GatewayAddress != "" {
		arguments = append(arguments, "--gateway", m.options.GatewayAddress)
	}
	if m.options.GatewayServerName != "" {
		arguments = append(arguments, "--gateway-server-name", m.options.GatewayServerName)
	}
	if m.options.CAFile != "" {
		arguments = append(arguments, "--gateway-ca", m.options.CAFile)
	}
	if m.options.ClientCert != "" && m.options.ClientKey != "" {
		arguments = append(arguments,
			"--client-cert", m.options.ClientCert,
			"--client-key", m.options.ClientKey,
		)
	}
	command := exec.Command(helper, arguments...)
	command.Stdout = nil
	command.Stderr = nil
	command.Stdin = nil
	if directory := filepath.Dir(m.options.StatePath); directory != "" {
		command.Dir = directory
	}
	configureDetached(command)
	if err := command.Start(); err != nil {
		return fmt.Errorf("start detached upgrade helper: %w", err)
	}
	_ = command.Process.Release()
	return m.writeState(State{
		SchemaVersion: 1, JobID: update.JobID, Status: "staging", Phase: "staged",
		PreviousVersion: m.options.Version, TargetVersion: update.Version,
		Detail: "detached upgrade helper started", UpdatedAt: time.Now().UTC(),
	})
}

func (m *Manager) report(ctx context.Context, client *http.Client, baseURL string, update Manifest, state, detail string) error {
	body := strings.NewReader(fmt.Sprintf(
		`{"state":%q,"phase":%q,"version":%q,"previous_version":%q,"detail":%q}`,
		state, state, m.options.Version, m.options.Version, truncate(detail, 1000),
	))
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, resolveURL(baseURL, update.ReportPath), body,
	)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if m.options.TerminalID != "" {
		request.Header.Set("X-AgenticGuard-Terminal-ID", m.options.TerminalID)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("report upgrade state status %d", response.StatusCode)
	}
	return nil
}

func (m *Manager) writeState(value State) error {
	m.mu.Lock()
	m.state = value
	m.mu.Unlock()
	return WriteState(m.options.StatePath, value)
}

func LoadState(path string) (State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var value State
	if err := json.Unmarshal(data, &value); err != nil {
		return State{}, fmt.Errorf("decode upgrade state: %w", err)
	}
	return value, nil
}

func WriteState(path string, value State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".upgrade-state-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func resolveURL(baseURL, path string) string {
	parsed, err := url.Parse(strings.TrimSuffix(baseURL, "/healthz"))
	if err != nil {
		return strings.TrimSuffix(baseURL, "/healthz") + path
	}
	parsed.Path = path
	parsed.RawQuery = ""
	return parsed.String()
}

func safeFilename(value string) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '-' || character == '_' || character == '.' {
			builder.WriteRune(character)
		}
	}
	if builder.Len() == 0 {
		return "upgrade"
	}
	value = builder.String()
	if value == "." || value == ".." {
		return "upgrade"
	}
	return value
}

func stagedUpgradeHelperName(jobID, platform string) string {
	name := "upgrade-helper-" + safeFilename(jobID)
	if strings.EqualFold(strings.TrimSpace(platform), "windows") {
		return name + ".exe"
	}
	return name
}

func truncate(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func copyExecutable(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), ".upgrade-helper-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if _, err := io.Copy(temporary, input); err != nil {
		return err
	}
	if err := temporary.Chmod(info.Mode().Perm() | 0o700); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, target)
}

type packageEntry struct {
	Name string
	Mode fs.FileMode
}

func packageEntries(path string) ([]packageEntry, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return nil, errors.New("upgrade package is not a valid zip archive")
	}
	defer reader.Close()
	if len(reader.File) == 0 || len(reader.File) > 2000 {
		return nil, errors.New("upgrade package entry count is invalid")
	}
	var total uint64
	result := make([]packageEntry, 0, len(reader.File))
	hasGuard := false
	for _, file := range reader.File {
		if file.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("upgrade package contains a symbolic link: %s", file.Name)
		}
		name := strings.TrimPrefix(file.Name, "./")
		if name == "manifest.json" {
			continue
		}
		if name == "guard" {
			hasGuard = true
			result = append(result, packageEntry{Name: name, Mode: file.Mode()})
			total += file.UncompressedSize64
			continue
		}
		if !strings.HasPrefix(name, "payload/") {
			return nil, fmt.Errorf("unsupported upgrade package entry: %s", file.Name)
		}
		relative := strings.TrimPrefix(name, "payload/")
		if relative == "" || filepath.IsAbs(relative) ||
			filepath.Clean(relative) != relative ||
			relative == ".." || strings.HasPrefix(relative, "../") {
			return nil, fmt.Errorf("unsafe upgrade package path: %s", file.Name)
		}
		if !file.FileInfo().IsDir() {
			hasGuard = hasGuard || relative == "bin/guard"
		}
		result = append(result, packageEntry{Name: name, Mode: file.Mode()})
		total += file.UncompressedSize64
		if total > uint64(maxPackageBytes) {
			return nil, errors.New("upgrade package expands beyond the size limit")
		}
	}
	if !hasGuard {
		return nil, errors.New("upgrade package does not contain guard or payload/bin/guard")
	}
	return result, nil
}

func ValidatePackage(path string) error {
	_, err := packageEntries(path)
	return err
}
