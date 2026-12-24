package runtimeplugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	Capability                 = "runtime-collector-distribution-v1"
	maxPackageBytes            = int64(512 << 20)
	maxUncompressedPackageSize = int64(512 << 20)
)

type Manifest struct {
	JobID        string    `json:"job_id"`
	PackageID    string    `json:"package_id"`
	Collector    string    `json:"collector"`
	Platform     string    `json:"platform"`
	Architecture string    `json:"architecture"`
	Version      string    `json:"version"`
	Filename     string    `json:"filename"`
	SizeBytes    int64     `json:"size_bytes"`
	SHA256       string    `json:"sha256"`
	DownloadPath string    `json:"download_path"`
	ReportPath   string    `json:"report_path"`
	FromVersion  string    `json:"from_version,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`
}

type Options struct {
	Enabled      bool
	TerminalID   string
	Root         string
	Collector    string
	Platform     string
	Architecture string
	Prepare      func() error
	Activate     func() error
}

type pluginInfo struct {
	PackageID    string    `json:"package_id"`
	JobID        string    `json:"job_id"`
	Collector    string    `json:"collector"`
	Platform     string    `json:"platform"`
	Architecture string    `json:"architecture"`
	Version      string    `json:"version"`
	SHA256       string    `json:"sha256"`
	InstalledAt  time.Time `json:"installed_at"`
}

type Manager struct {
	options Options

	mu      sync.Mutex
	active  string
	info    pluginInfo
	jobID   string
	state   string
	detail  string
	version string
	retryAt time.Time
}

func CurrentCollector(goos string) string {
	switch goos {
	case "linux":
		return "adr"
	case "windows":
		return "sysmon"
	default:
		return ""
	}
}

func NewManager(options Options) (*Manager, error) {
	options.TerminalID = strings.TrimSpace(options.TerminalID)
	options.Root = strings.TrimSpace(options.Root)
	options.Collector = normalizeCollector(options.Collector)
	options.Platform = normalizePlatform(options.Platform)
	options.Architecture = normalizeArchitecture(options.Architecture)
	if options.Root == "" {
		return nil, errors.New("runtime collector plugin root is required")
	}
	if options.Collector == "" || options.Platform == "" || options.Architecture == "" {
		return &Manager{options: options}, nil
	}
	manager := &Manager{options: options}
	info, err := loadPluginInfo(manager.infoPath())
	if err == nil && validInstalledPlugin(manager.collectorRoot(), options.Collector) &&
		info.Collector == options.Collector &&
		info.Platform == options.Platform &&
		info.Architecture == options.Architecture {
		manager.info = info
		manager.version = info.Version
		manager.jobID = info.JobID
		manager.state = "succeeded"
		manager.detail = "runtime collector installed and activated"
	}
	return manager, nil
}

func (m *Manager) SetActivate(activate func() error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.options.Activate = activate
	m.mu.Unlock()
}

func (m *Manager) SetPrepare(prepare func() error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.options.Prepare = prepare
	m.mu.Unlock()
}

func (m *Manager) ActivateInstalled() error {
	if m == nil || !m.options.Enabled {
		return nil
	}
	m.mu.Lock()
	installed := m.info.Version != ""
	activate := m.options.Activate
	m.mu.Unlock()
	if !installed || activate == nil {
		return nil
	}
	if err := activate(); err != nil {
		m.setJobState("failed", err.Error())
		return err
	}
	if m.jobID != "" {
		m.setJobState("succeeded", "runtime collector installed and activated")
	}
	return nil
}

func (m *Manager) InstalledVersion() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info.Version
}

func (m *Manager) Headers() map[string]string {
	if m == nil || m.options.Collector == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := map[string]string{
		"collector": m.options.Collector,
		"platform":  m.options.Platform,
		"arch":      m.options.Architecture,
	}
	if m.version != "" {
		result["version"] = m.version
	}
	if m.jobID != "" {
		result["job_id"] = safeHeaderValue(m.jobID, 200)
		result["state"] = safeHeaderValue(m.state, 80)
		result["detail"] = safeHeaderValue(m.detail, 800)
	}
	return result
}

func (m *Manager) Observe(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	update *Manifest,
) {
	if m == nil || !m.options.Enabled || client == nil || update == nil ||
		strings.TrimSpace(update.JobID) == "" ||
		update.Collector != m.options.Collector ||
		normalizePlatform(update.Platform) != m.options.Platform ||
		normalizeArchitecture(update.Architecture) != m.options.Architecture {
		return
	}
	m.mu.Lock()
	if m.active != "" {
		m.mu.Unlock()
		return
	}
	if m.jobID == update.JobID {
		switch m.state {
		case "downloading", "verifying", "installing", "activating",
			"succeeded":
			m.mu.Unlock()
			return
		case "failed":
			if time.Now().Before(m.retryAt) {
				m.mu.Unlock()
				return
			}
		}
	}
	m.active = update.JobID
	m.jobID = update.JobID
	m.state = "running"
	m.detail = "runtime collector task assigned through mTLS"
	m.retryAt = time.Time{}
	m.mu.Unlock()
	go func() {
		downloadContext, cancel := context.WithTimeout(
			context.Background(),
			5*time.Minute,
		)
		defer cancel()
		defer func() {
			m.mu.Lock()
			m.active = ""
			m.mu.Unlock()
		}()
		if err := m.downloadAndInstall(
			downloadContext,
			client,
			baseURL,
			*update,
		); err != nil {
			m.setJobState("failed", err.Error())
			m.mu.Lock()
			m.retryAt = time.Now().Add(30 * time.Second)
			m.mu.Unlock()
			_ = m.report(downloadContext, client, baseURL, *update, "failed", err.Error())
		}
	}()
}

func (m *Manager) downloadAndInstall(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	update Manifest,
) error {
	if update.SizeBytes <= 0 || update.SizeBytes > maxPackageBytes {
		return errors.New("runtime collector package size is invalid")
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(update.SHA256))
	if err != nil || len(decoded) != sha256.Size {
		return errors.New("runtime collector package SHA-256 is invalid")
	}
	if !strings.HasPrefix(update.DownloadPath, "/") ||
		!strings.HasPrefix(update.ReportPath, "/") {
		return errors.New("runtime collector transport paths are invalid")
	}
	m.setJobState("downloading", "download started over mTLS")
	_ = m.report(ctx, client, baseURL, update, "downloading", "download started")
	updatesDirectory := filepath.Join(m.options.Root, "updates")
	if err := os.MkdirAll(updatesDirectory, 0o700); err != nil {
		return err
	}
	target := filepath.Join(
		updatesDirectory,
		safeFilename(update.JobID)+".zip",
	)
	temporary, err := os.CreateTemp(updatesDirectory, ".download-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		resolveURL(baseURL, update.DownloadPath),
		nil,
	)
	if err != nil {
		return err
	}
	if m.options.TerminalID != "" {
		request.Header.Set("X-AgenticGuard-Terminal-ID", m.options.TerminalID)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download runtime collector package: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return fmt.Errorf(
			"download runtime collector package status %d",
			response.StatusCode,
		)
	}
	hash := sha256.New()
	limited := io.LimitReader(response.Body, update.SizeBytes+1)
	size, err := io.Copy(io.MultiWriter(temporary, hash), limited)
	if err != nil {
		return err
	}
	if size != update.SizeBytes {
		return fmt.Errorf(
			"runtime collector package size %d does not match expected %d",
			size,
			update.SizeBytes,
		)
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(digest, update.SHA256) {
		return errors.New("runtime collector package SHA-256 verification failed")
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		return err
	}
	m.setJobState("verifying", "package size and SHA-256 verified")
	_ = m.report(
		ctx,
		client,
		baseURL,
		update,
		"verifying",
		"package size and SHA-256 verified",
	)
	if err := ValidatePackage(target, m.options.Collector, m.options.Platform); err != nil {
		return fmt.Errorf("validate runtime collector package: %w", err)
	}
	m.mu.Lock()
	prepare := m.options.Prepare
	m.mu.Unlock()
	if prepare != nil {
		if err := prepare(); err != nil {
			return fmt.Errorf("prepare runtime collector installation: %w", err)
		}
	}
	m.setJobState("installing", "installing verified runtime collector")
	_ = m.report(
		ctx,
		client,
		baseURL,
		update,
		"installing",
		"installing verified runtime collector",
	)
	commit, restore, err := m.installPackage(target, update)
	if err != nil {
		return fmt.Errorf("install runtime collector: %w", err)
	}
	m.mu.Lock()
	activate := m.options.Activate
	m.mu.Unlock()
	if activate == nil {
		_ = restore()
		return errors.New("runtime collector activation is unavailable")
	}
	m.setJobState("activating", "starting installed runtime collector")
	_ = m.report(
		ctx,
		client,
		baseURL,
		update,
		"activating",
		"starting installed runtime collector",
	)
	if err := activate(); err != nil {
		_ = restore()
		_ = activate()
		return fmt.Errorf("activate runtime collector: %w", err)
	}
	if err := commit(); err != nil {
		return fmt.Errorf("finalize runtime collector installation: %w", err)
	}
	m.mu.Lock()
	m.version = update.Version
	m.state = "succeeded"
	m.detail = "runtime collector installed and activated"
	m.mu.Unlock()
	_ = m.report(
		ctx,
		client,
		baseURL,
		update,
		"succeeded",
		"runtime collector installed and activated",
	)
	return nil
}

func (m *Manager) installPackage(
	packagePath string,
	update Manifest,
) (func() error, func() error, error) {
	collectorRoot := m.collectorRoot()
	if err := os.MkdirAll(filepath.Dir(collectorRoot), 0o700); err != nil {
		return nil, nil, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(collectorRoot), ".stage-*")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(stage)
	if err := extractPackage(packagePath, stage, update.Collector); err != nil {
		return nil, nil, err
	}
	info := pluginInfo{
		PackageID: update.PackageID, JobID: update.JobID,
		Collector: m.options.Collector, Platform: m.options.Platform,
		Architecture: m.options.Architecture, Version: update.Version,
		SHA256: update.SHA256, InstalledAt: time.Now().UTC(),
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(
		filepath.Join(stage, "plugin-info.json"),
		data,
		0o600,
	); err != nil {
		return nil, nil, err
	}
	backup := filepath.Join(
		filepath.Dir(collectorRoot),
		"."+filepath.Base(collectorRoot)+".backup-"+update.JobID,
	)
	_ = os.RemoveAll(backup)
	hadPrevious := false
	if _, err := os.Stat(collectorRoot); err == nil {
		if err := os.Rename(collectorRoot, backup); err != nil {
			return nil, nil, fmt.Errorf("backup existing runtime collector: %w", err)
		}
		hadPrevious = true
	}
	if err := os.Rename(stage, collectorRoot); err != nil {
		if hadPrevious {
			_ = os.Rename(backup, collectorRoot)
		}
		return nil, nil, fmt.Errorf("activate staged runtime collector: %w", err)
	}
	var once sync.Once
	restore := func() error {
		var restoreErr error
		once.Do(func() {
			if err := os.RemoveAll(collectorRoot); err != nil {
				restoreErr = err
				return
			}
			if hadPrevious {
				restoreErr = os.Rename(backup, collectorRoot)
			}
			info, _ := loadPluginInfo(filepath.Join(collectorRoot, "plugin-info.json"))
			m.mu.Lock()
			m.info = info
			m.version = info.Version
			m.mu.Unlock()
		})
		return restoreErr
	}
	commit := func() error {
		if hadPrevious {
			return os.RemoveAll(backup)
		}
		return nil
	}
	m.mu.Lock()
	m.info = info
	m.version = info.Version
	m.mu.Unlock()
	return commit, restore, nil
}

func (m *Manager) setJobState(state, detail string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.state = state
	m.detail = detail
	m.mu.Unlock()
}

func (m *Manager) report(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	update Manifest,
	state,
	detail string,
) error {
	body := strings.NewReader(fmt.Sprintf(
		`{"state":%q,"phase":%q,"version":%q,"detail":%q}`,
		state,
		state,
		update.Version,
		truncate(detail, 1000),
	))
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		resolveURL(baseURL, update.ReportPath),
		body,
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
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return fmt.Errorf(
			"report runtime collector status %d",
			response.StatusCode,
		)
	}
	return nil
}

func ValidatePackage(path, collector, platform string) error {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return errors.New("runtime collector package is not a valid zip archive")
	}
	defer reader.Close()
	expected := expectedPackageFiles(collector)
	if len(expected) == 0 {
		return errors.New("unsupported runtime collector")
	}
	platform = normalizePlatform(platform)
	if platform != "linux" && platform != "windows" {
		return errors.New("unsupported runtime collector platform")
	}
	seen := make(map[string]struct{}, len(expected))
	var total int64
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || file.Mode()&os.ModeSymlink != 0 ||
			filepath.Base(file.Name) != file.Name {
			return fmt.Errorf("unsupported runtime collector package entry: %s", file.Name)
		}
		if _, allowed := expected[file.Name]; !allowed {
			return fmt.Errorf("unexpected runtime collector package entry: %s", file.Name)
		}
		if _, duplicate := seen[file.Name]; duplicate {
			return fmt.Errorf("duplicate runtime collector package entry: %s", file.Name)
		}
		seen[file.Name] = struct{}{}
		if file.UncompressedSize64 > uint64(maxUncompressedPackageSize) {
			return fmt.Errorf("runtime collector entry is too large: %s", file.Name)
		}
		total += int64(file.UncompressedSize64)
		if total > maxUncompressedPackageSize {
			return errors.New("runtime collector package expands beyond the size limit")
		}
		stream, err := file.Open()
		if err != nil {
			return err
		}
		prefix := make([]byte, 4)
		n, readErr := io.ReadFull(stream, prefix)
		closeErr := stream.Close()
		if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		switch file.Name {
		case "adr":
			if n < 4 || !bytes.Equal(prefix[:4], []byte{0x7f, 'E', 'L', 'F'}) {
				return errors.New("ADR collector binary is not an ELF executable")
			}
		case "Sysmon64.exe":
			if n < 2 || !bytes.Equal(prefix[:2], []byte{'M', 'Z'}) {
				return errors.New("Sysmon binary is not a Windows executable")
			}
		}
	}
	for name := range expected {
		if _, found := seen[name]; !found {
			return fmt.Errorf("runtime collector package is missing %s", name)
		}
	}
	return nil
}

func extractPackage(path, destination, collector string) error {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer reader.Close()
	expected := expectedPackageFiles(collector)
	for _, file := range reader.File {
		if _, allowed := expected[file.Name]; !allowed ||
			file.FileInfo().IsDir() || file.Mode()&os.ModeSymlink != 0 ||
			filepath.Base(file.Name) != file.Name {
			return fmt.Errorf("unsafe runtime collector package entry: %s", file.Name)
		}
		source, err := file.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if file.Name == "adr" || file.Name == "Sysmon64.exe" {
			mode = 0o755
		}
		target := filepath.Join(destination, file.Name)
		output, err := os.OpenFile(
			target,
			os.O_CREATE|os.O_EXCL|os.O_WRONLY,
			mode,
		)
		if err != nil {
			_ = source.Close()
			return err
		}
		_, copyErr := io.Copy(
			output,
			io.LimitReader(source, maxUncompressedPackageSize+1),
		)
		closeOut := output.Close()
		closeIn := source.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOut != nil {
			return closeOut
		}
		if closeIn != nil {
			return closeIn
		}
	}
	return nil
}

func expectedPackageFiles(collector string) map[string]struct{} {
	switch normalizeCollector(collector) {
	case "adr":
		return map[string]struct{}{
			"adr": {}, "agenticguard-adr.yaml": {},
		}
	case "sysmon":
		return map[string]struct{}{
			"Sysmon64.exe": {}, "agenticguard-sysmon.xml": {}, "Eula.txt": {},
		}
	default:
		return nil
	}
}

func validInstalledPlugin(directory, collector string) bool {
	for name := range expectedPackageFiles(collector) {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return false
		}
	}
	_, err := loadPluginInfo(filepath.Join(directory, "plugin-info.json"))
	return err == nil
}

func loadPluginInfo(path string) (pluginInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return pluginInfo{}, err
	}
	var info pluginInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return pluginInfo{}, err
	}
	if info.Version == "" || info.Collector == "" ||
		info.Platform == "" || info.Architecture == "" {
		return pluginInfo{}, errors.New("runtime collector plugin metadata is incomplete")
	}
	return info, nil
}

func (m *Manager) collectorRoot() string {
	return filepath.Join(m.options.Root, m.options.Collector)
}

func (m *Manager) infoPath() string {
	return filepath.Join(m.collectorRoot(), "plugin-info.json")
}

func normalizeCollector(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "adr":
		return "adr"
	case "sysmon":
		return "sysmon"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func normalizePlatform(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "linux":
		return "linux"
	case "windows", "win":
		return "windows"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func normalizeArchitecture(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "amd64", "x86_64", "x64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func resolveURL(baseURL, path string) string {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return path
	}
	target, err := url.Parse(path)
	if err != nil {
		return path
	}
	return base.ResolveReference(target).String()
}

func safeFilename(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "runtime-collector"
	}
	var builder strings.Builder
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z',
			character >= 'A' && character <= 'Z',
			character >= '0' && character <= '9',
			character == '-', character == '_', character == '.':
			builder.WriteRune(character)
		default:
			builder.WriteByte('_')
		}
	}
	result := strings.Trim(builder.String(), ".")
	if result == "" {
		return "runtime-collector"
	}
	if len(result) > 160 {
		result = result[:160]
	}
	return result
}

func safeHeaderValue(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	return truncate(value, limit)
}

func truncate(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit]
}
