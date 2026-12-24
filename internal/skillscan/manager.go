package skillscan

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	DefaultAutoUploadLimit = 100 << 20
	ActiveUploadLimit      = 512 << 20
	DefaultInterval        = time.Minute
	DefaultSyncTimeout     = 25 * time.Minute
	maxSkillDigestFiles    = 25000
)

var ErrArchiveTooLarge = errors.New("skill archive exceeds upload limit")

type Remote interface {
	SkillScanPolicy(context.Context, string) (protocol.SkillScanPolicy, error)
	SkillScanCommands(context.Context, string) ([]protocol.SkillScanCommand, error)
	UploadSkillArchive(context.Context, protocol.SkillScanResult, string) (protocol.SkillScanResult, error)
	ReportSkillScanStatus(context.Context, protocol.SkillScanStatusUpdate) error
}

type State struct {
	SkillID      string     `json:"skill_id"`
	Path         string     `json:"path"`
	Digest       string     `json:"digest,omitempty"`
	Status       string     `json:"status"`
	RiskLevel    string     `json:"risk_level,omitempty"`
	RiskScore    int        `json:"risk_score,omitempty"`
	Summary      string     `json:"summary,omitempty"`
	Error        string     `json:"error,omitempty"`
	ArchiveBytes int64      `json:"archive_bytes,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
	ScannedAt    *time.Time `json:"scanned_at,omitempty"`
}

type Manager struct {
	store       *telemetry.Store
	remote      Remote
	terminalID  string
	statePath   string
	archiveDir  string
	interval    time.Duration
	autoLimit   int64
	syncTimeout time.Duration
	mu          sync.Mutex
	states      map[string]State
	reported    map[string]string
	lastSync    time.Time
	lastError   string
}

func NewManager(store *telemetry.Store, remote Remote, terminalID, statePath string, interval time.Duration, autoLimit int64) (*Manager, error) {
	if store == nil || remote == nil {
		return nil, errors.New("skill scan store and remote are required")
	}
	if statePath == "" {
		return nil, errors.New("skill scan state path is required")
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	if autoLimit <= 0 {
		autoLimit = DefaultAutoUploadLimit
	}
	states, err := loadStates(statePath)
	if err != nil {
		return nil, err
	}
	return &Manager{
		store: store, remote: remote, terminalID: terminalID, statePath: statePath,
		archiveDir: filepath.Join(filepath.Dir(statePath), ".tmp"),
		interval:   interval, autoLimit: autoLimit, syncTimeout: DefaultSyncTimeout,
		states: states, reported: make(map[string]string, len(states)),
	}, nil
}

func (m *Manager) Start(ctx context.Context) {
	go m.loop(ctx)
}

func (m *Manager) loop(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	for {
		m.Sync(ctx)
		timer.Reset(m.interval)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (m *Manager) Sync(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.syncTimeout <= 0 {
		m.syncTimeout = DefaultSyncTimeout
	}
	syncCtx, cancel := context.WithTimeout(ctx, m.syncTimeout)
	defer cancel()
	started := time.Now()
	if state, ok := m.remote.(interface{ ManagementConfigured() bool }); ok && !state.ManagementConfigured() {
		m.syncLocalInventory(started)
		return
	}
	policy, err := m.remote.SkillScanPolicy(syncCtx, m.terminalID)
	if err != nil {
		m.lastError = err.Error()
		log.Printf("skill scan policy sync failed: %v", err)
		return
	}
	commands, err := m.remote.SkillScanCommands(syncCtx, m.terminalID)
	if err != nil {
		m.lastError = err.Error()
		log.Printf("skill scan command sync failed: %v", err)
		return
	}
	requested := make(map[string]string, len(commands))
	for _, command := range commands {
		mode := strings.ToLower(strings.TrimSpace(command.Mode))
		if mode != protocol.SkillCommandFetch {
			mode = protocol.SkillCommandScan
		}
		requested[command.SkillID] = mode
	}
	skills := flattenSkills(m.store.Assets(), m.terminalID)
	current := make(map[string]bool, len(skills))
	for _, skill := range skills {
		current[skill.ID] = true
	}
	// Asset identities can change when a host is promoted to a standalone
	// Skill asset or when a temporary executable path is replaced by an app
	// bundle. Remove states keyed by the previous identity immediately so the
	// same Skill path is not published twice during the retention window.
	for id := range m.states {
		if !current[id] {
			delete(m.states, id)
		}
	}
	queuedChanged := false
	for _, skill := range skills {
		mode, requestedScan := requested[skill.ID]
		if !requestedScan || mode == protocol.SkillCommandFetch {
			continue
		}
		previous, found := m.states[skill.ID]
		if !found {
			previous = State{SkillID: skill.ID, Path: skill.Path}
		}
		if previous.Status == "queued" {
			continue
		}
		previous.Path = skill.Path
		previous.Status = "queued"
		previous.Error = ""
		previous.UpdatedAt = time.Now().UTC()
		m.states[skill.ID] = previous
		queuedChanged = true
	}
	if queuedChanged {
		m.publishProgress(policy, started)
	}
	retryableReset := false
	for _, skill := range skills {
		previous, found := m.states[skill.ID]
		if !found || previous.Status != "error" || !retryableSkillError(previous.Error) {
			continue
		}
		previous.Status = "unscanned"
		previous.Error = ""
		previous.UpdatedAt = time.Now().UTC()
		m.states[skill.ID] = previous
		retryableReset = true
	}
	if retryableReset {
		m.publishProgress(policy, started)
	}
	for _, skill := range skills {
		if syncCtx.Err() != nil {
			m.lastError = "skill scan cycle deadline reached; remaining skills stay pending"
			m.publishProgress(policy, started)
			return
		}
		digest, err := digestSkill(skill.Path)
		if err != nil {
			m.record(skill, State{SkillID: skill.ID, Path: skill.Path, Status: "error", Error: err.Error()})
			_ = m.remote.ReportSkillScanStatus(syncCtx, protocol.SkillScanStatusUpdate{
				TerminalID: m.terminalID, SkillID: skill.ID, Status: "error", Error: err.Error(),
			})
			m.publishProgress(policy, started)
			continue
		}
		previous, found := m.states[skill.ID]
		changed := !found || previous.Digest != digest
		if changed {
			previous = State{SkillID: skill.ID, Path: skill.Path, Digest: digest, Status: "unscanned"}
		}
		previous.Path = skill.Path
		previous.UpdatedAt = time.Now().UTC()
		requestMode, requestedScan := requested[skill.ID]
		fetchOnly := requestedScan && requestMode == protocol.SkillCommandFetch
		active := requestedScan && requestMode == protocol.SkillCommandScan
		shouldScan := active || (policy.AutoScan && !fetchOnly)
		if !shouldScan && !fetchOnly {
			m.states[skill.ID] = previous
			if previous.Status == "completed" || previous.Status == "partial" {
				m.reportExistingState(syncCtx, previous)
			}
			if changed {
				if found {
					_ = m.remote.ReportSkillScanStatus(syncCtx, protocol.SkillScanStatusUpdate{
						TerminalID: m.terminalID, SkillID: skill.ID, Digest: digest,
						Status: "unscanned",
					})
				}
				m.publishProgress(policy, started)
			}
			continue
		}
		if !active && !fetchOnly && (previous.Status == "completed" || previous.Status == "partial") && previous.ScannedAt != nil {
			m.states[skill.ID] = previous
			m.reportExistingState(syncCtx, previous)
			continue
		}
		archivePath, size, archiveSHA, archiveErr := archiveSkill(
			skill.Path, m.uploadLimit(active || fetchOnly), m.archiveDir,
		)
		if archiveErr != nil {
			status := "error"
			if errors.Is(archiveErr, ErrArchiveTooLarge) {
				status = "too_large"
			}
			previous.Status = status
			previous.Error = archiveErr.Error()
			previous.UpdatedAt = time.Now().UTC()
			m.states[skill.ID] = previous
			_ = m.remote.ReportSkillScanStatus(syncCtx, protocol.SkillScanStatusUpdate{
				TerminalID: m.terminalID, SkillID: skill.ID, Digest: digest,
				Status: status, Error: archiveErr.Error(),
			})
			m.publishProgress(policy, started)
			continue
		}
		previous.Status = "scanning"
		previous.ArchiveBytes = size
		previous.UpdatedAt = time.Now().UTC()
		m.states[skill.ID] = previous
		m.publishProgress(policy, started)
		result, uploadErr := m.remote.UploadSkillArchive(syncCtx, protocol.SkillScanResult{
			SkillID: skill.ID, TerminalID: m.terminalID, AgentID: skill.AgentID,
			AgentName: skill.Agent, Name: skill.Name, FilePath: skill.Path,
			SkillType: skill.Type, Digest: digest, ArchiveBytes: size, AutoScan: !active,
			RequestMode: requestMode, ArchiveSHA256: archiveSHA,
		}, archivePath)
		removeSkillArchive(archivePath)
		if uploadErr != nil {
			if syncCtx.Err() != nil {
				previous.Status = "unscanned"
				previous.Error = ""
				previous.UpdatedAt = time.Now().UTC()
				m.states[skill.ID] = previous
				m.lastError = "skill scan cycle deadline reached; current skill stays pending"
				m.publishProgress(policy, started)
				return
			}
			previous.Status = "error"
			previous.Error = uploadErr.Error()
			previous.UpdatedAt = time.Now().UTC()
			m.states[skill.ID] = previous
			m.publishProgress(policy, started)
			continue
		}
		previous.Status = result.Status
		previous.Digest = firstNonEmpty(result.Digest, digest)
		previous.RiskLevel = result.RiskLevel
		previous.RiskScore = result.RiskScore
		previous.Summary = result.Summary
		previous.Error = ""
		previous.ArchiveBytes = firstNonZero(result.ArchiveBytes, size)
		previous.ScannedAt = result.ScannedAt
		previous.UpdatedAt = time.Now().UTC()
		if archiveSHA != "" && previous.ArchiveBytes == 0 {
			previous.ArchiveBytes = size
		}
		m.states[skill.ID] = previous
		m.publishProgress(policy, started)
	}
	if err := m.saveStates(); err != nil {
		m.lastError = err.Error()
		log.Printf("persist skill scan state: %v", err)
		return
	}
	m.lastSync = time.Now().UTC()
	m.lastError = ""
	m.publish(policy, time.Since(started))
}

// syncLocalInventory keeps Skill discovery and counts available in standalone
// mode without pretending that platform-backed content scanning ran.
func (m *Manager) syncLocalInventory(started time.Time) {
	skills := flattenSkills(m.store.Assets(), m.terminalID)
	current := make(map[string]bool, len(skills))
	for _, skill := range skills {
		current[skill.ID] = true
		state, found := m.states[skill.ID]
		if !found {
			state = State{SkillID: skill.ID, Status: "unscanned"}
		}
		if state.Path != skill.Path {
			state.Path = skill.Path
			state.UpdatedAt = time.Now().UTC()
		}
		m.states[skill.ID] = state
	}
	for id := range m.states {
		if !current[id] {
			delete(m.states, id)
		}
	}
	if err := m.saveStates(); err != nil {
		m.lastError = err.Error()
		log.Printf("persist local skill inventory: %v", err)
		return
	}
	m.lastSync = time.Now().UTC()
	m.lastError = ""
	m.publish(protocol.SkillScanPolicy{TerminalID: m.terminalID, AutoScan: false}, time.Since(started))
}

func retryableSkillError(message string) bool {
	message = strings.ToLower(message)
	return strings.Contains(message, "context deadline exceeded") ||
		strings.Contains(message, "context canceled") ||
		strings.Contains(message, "unexpected eof") ||
		strings.HasSuffix(strings.TrimSpace(message), "eof") ||
		strings.Contains(message, "connection reset") ||
		strings.Contains(message, "broken pipe") ||
		strings.Contains(message, "gateway status 502") ||
		strings.Contains(message, "gateway status 503") ||
		strings.Contains(message, "gateway status 504")
}

// reportExistingState restores the platform view after a lost or newly-created
// database record. State files are the local source of truth for completed
// scans, but earlier versions only reported state transitions, so a platform
// record could remain "unscanned" indefinitely. Report once per state
// fingerprint during each Guard process lifetime.
func (m *Manager) reportExistingState(ctx context.Context, state State) {
	if state.SkillID == "" || (state.Status != "completed" && state.Status != "partial") {
		return
	}
	update := protocol.SkillScanStatusUpdate{
		TerminalID:   m.terminalID,
		SkillID:      state.SkillID,
		Digest:       state.Digest,
		Status:       state.Status,
		RiskLevel:    state.RiskLevel,
		RiskScore:    state.RiskScore,
		Summary:      state.Summary,
		Error:        state.Error,
		ArchiveBytes: state.ArchiveBytes,
		ScannedAt:    state.ScannedAt,
	}
	fingerprint := skillStateFingerprint(update)
	if m.reported[state.SkillID] == fingerprint {
		return
	}
	if err := m.remote.ReportSkillScanStatus(ctx, update); err != nil {
		return
	}
	m.reported[state.SkillID] = fingerprint
}

func skillStateFingerprint(update protocol.SkillScanStatusUpdate) string {
	scannedAt := ""
	if update.ScannedAt != nil {
		scannedAt = update.ScannedAt.UTC().Format(time.RFC3339Nano)
	}
	return strings.Join([]string{
		update.Digest, update.Status, update.RiskLevel,
		fmt.Sprint(update.RiskScore), update.Summary, update.Error,
		fmt.Sprint(update.ArchiveBytes), scannedAt,
	}, "\x00")
}

func (m *Manager) publishProgress(policy protocol.SkillScanPolicy, started time.Time) {
	if err := m.saveStates(); err != nil {
		m.lastError = err.Error()
		log.Printf("persist skill scan progress: %v", err)
		return
	}
	m.lastSync = time.Now().UTC()
	m.publish(policy, time.Since(started))
}

type skillRef struct {
	ID         string
	AgentID    string
	Agent      string
	Name       string
	Path       string
	Type       string
	Standalone bool
}

func flattenSkills(assets []telemetry.AssetSummary, terminalID string) []skillRef {
	byPath := make(map[string]skillRef)
	for _, asset := range assets {
		for _, skill := range asset.Skills {
			candidate := skillRef{
				AgentID:    asset.ID,
				Agent:      asset.DisplayName,
				Name:       skill.Name,
				Path:       skill.FilePath,
				Type:       skillType(asset.AssetType, skill.Tools),
				Standalone: asset.AssetType == "skill" || asset.Category == "skill",
			}
			key := strings.ToLower(strings.TrimSpace(filepath.Clean(skill.FilePath)))
			if key == "" || key == "." {
				key = strings.ToLower(strings.TrimSpace(skill.Identity))
			}
			if key == "" {
				key = strings.ToLower(skill.Name)
			}
			existing, found := byPath[key]
			if !found ||
				candidate.Standalone && !existing.Standalone ||
				candidate.Standalone == existing.Standalone && candidate.AgentID < existing.AgentID {
				byPath[key] = candidate
			}
		}
	}
	skills := make([]skillRef, 0, len(byPath))
	for _, skill := range byPath {
		skill.ID = protocol.SkillID(terminalID, skill.AgentID, skill.Path)
		skills = append(skills, skill)
	}
	sort.Slice(skills, func(i, j int) bool { return skills[i].Path < skills[j].Path })
	return skills
}

func (m *Manager) uploadLimit(active bool) int64 {
	if active {
		return ActiveUploadLimit
	}
	return m.autoLimit
}

func (m *Manager) record(skill skillRef, state State) {
	state.SkillID, state.Path = skill.ID, skill.Path
	state.UpdatedAt = time.Now().UTC()
	m.states[skill.ID] = state
}

func (m *Manager) saveStates() error {
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		return err
	}
	temporary := m.statePath + ".tmp"
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(m.states))
	for key := range m.states {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	encoder := json.NewEncoder(file)
	for _, key := range keys {
		if err := encoder.Encode(m.states[key]); err != nil {
			_ = file.Close()
			return err
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, m.statePath)
}

func (m *Manager) publish(policy protocol.SkillScanPolicy, duration time.Duration) {
	snapshot := telemetry.SkillScanSnapshot{
		AutoScan: policy.AutoScan, LastSync: m.lastSync, LastError: m.lastError,
		LastDuration: duration.Milliseconds(), Items: make([]telemetry.SkillScanItem, 0, len(m.states)),
	}
	for _, state := range m.states {
		item := telemetry.SkillScanItem{
			SkillID: state.SkillID, Path: state.Path, Digest: state.Digest,
			Status: state.Status, RiskLevel: state.RiskLevel, RiskScore: state.RiskScore,
			Summary: state.Summary, Error: state.Error, UpdatedAt: state.UpdatedAt,
			ScannedAt: state.ScannedAt,
		}
		snapshot.Items = append(snapshot.Items, item)
		snapshot.Total++
		switch state.Status {
		case "completed":
			snapshot.Scanned++
		case "partial":
			snapshot.Scanned++
			snapshot.Partial++
		case "too_large":
			snapshot.TooLarge++
		case "error":
			snapshot.Errors++
		default:
			snapshot.Pending++
		}
	}
	sort.Slice(snapshot.Items, func(i, j int) bool { return snapshot.Items[i].Path < snapshot.Items[j].Path })
	m.store.SetSkillScanSnapshot(snapshot)
}

func loadStates(path string) (map[string]State, error) {
	states := make(map[string]State)
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return states, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	for {
		var state State
		if err := decoder.Decode(&state); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode skill scan state: %w", err)
		}
		if state.SkillID != "" {
			states[state.SkillID] = state
		}
	}
	return states, nil
}

func digestSkill(path string) (string, error) {
	const (
		maxFileBytes  = 20 << 20
		maxTotalBytes = 100 << 20
	)
	root := filepath.Dir(path)
	type fileRecord struct {
		path     string
		relative string
		size     int64
	}
	var entries []fileRecord
	var total int64
	err := filepath.WalkDir(root, func(current string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if len(entries) >= maxSkillDigestFiles {
			return fmt.Errorf("skill contains more than %d files", maxSkillDigestFiles)
		}
		if info.Size() > maxFileBytes {
			return fmt.Errorf("skill file exceeds %d bytes", maxFileBytes)
		}
		total += info.Size()
		if total > maxTotalBytes {
			return fmt.Errorf("skill folder exceeds %d bytes", maxTotalBytes)
		}
		relative, err := filepath.Rel(root, current)
		if err != nil || relative == "." || filepath.IsAbs(relative) ||
			relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("skill file escapes its root")
		}
		entries = append(entries, fileRecord{path: current, relative: filepath.ToSlash(relative), size: info.Size()})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].relative < entries[j].relative })
	hash := sha256.New()
	for _, item := range entries {
		_, _ = io.WriteString(hash, item.relative+"\x00")
		source, err := os.Open(item.path)
		if err != nil {
			return "", err
		}
		written, copyErr := io.Copy(hash, io.LimitReader(source, item.size+1))
		closeErr := source.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		if written != item.size {
			return "", errors.New("skill file changed while hashing")
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func archiveSkill(skillFile string, limit int64, requestedTempDir ...string) (string, int64, string, error) {
	root := filepath.Dir(skillFile)
	tempDir := ""
	if len(requestedTempDir) > 0 {
		tempDir = strings.TrimSpace(requestedTempDir[0])
	}
	if tempDir == "" {
		var err error
		tempDir, err = skillArchiveTempDir()
		if err != nil {
			return "", 0, "", err
		}
	}
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return "", 0, "", fmt.Errorf("create skill archive directory: %w", err)
	}
	_ = os.Chmod(tempDir, 0o700)
	file, err := os.CreateTemp(tempDir, "agenticguard-skill-*.tar.gz")
	if err != nil {
		return "", 0, "", err
	}
	file.Chmod(0o600)
	path := file.Name()
	cleanup := func(err error) (string, int64, string, error) {
		_ = file.Close()
		_ = os.Remove(path)
		return "", 0, "", err
	}
	limitWriter := &limitedWriter{writer: file, limit: limit}
	hash := sha256.New()
	gzipWriter, _ := gzip.NewWriterLevel(io.MultiWriter(limitWriter, hash), gzip.BestSpeed)
	tarWriter := tar.NewWriter(gzipWriter)
	err = filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relative)
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		source, err := os.Open(current)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tarWriter, source)
		closeErr := source.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if err != nil {
		_ = tarWriter.Close()
		_ = gzipWriter.Close()
		if errors.Is(err, ErrArchiveTooLarge) {
			return cleanup(ErrArchiveTooLarge)
		}
		return cleanup(err)
	}
	if err := tarWriter.Close(); err != nil {
		return cleanup(err)
	}
	if err := gzipWriter.Close(); err != nil {
		return cleanup(err)
	}
	if err := file.Sync(); err != nil {
		return cleanup(err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", 0, "", err
	}
	return path, limitWriter.written, hex.EncodeToString(hash.Sum(nil)), nil
}

func removeSkillArchive(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		lastErr = os.Remove(path)
		if lastErr == nil || errors.Is(lastErr, os.ErrNotExist) {
			return
		}
		time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
	}
	log.Printf("remove skill archive %q: %v", path, lastErr)
}

// skillArchiveTempDir deliberately avoids the process temporary directory.
// A guard launched by the macOS pkg installer can inherit TMPDIR pointing into
// the installer's PKInstallSandbox, which is removed when installation finishes.
// The user cache is stable across that transition and remains private to the
// account running guard.
func skillArchiveTempDir() (string, error) {
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		dir := filepath.Join(cacheDir, "AgenticGuard", "skill-scan-tmp")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			_ = os.Chmod(dir, 0o700)
			return dir, nil
		}
	}
	dir := strings.TrimSpace(os.TempDir())
	if dir == "" {
		return "", errors.New("no usable temporary directory for skill archives")
	}
	return dir, nil
}

type limitedWriter struct {
	writer  io.Writer
	limit   int64
	written int64
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	if w.written+int64(len(data)) > w.limit {
		return 0, ErrArchiveTooLarge
	}
	n, err := w.writer.Write(data)
	w.written += int64(n)
	return n, err
}

func skillType(assetType string, tools []string) string {
	if len(tools) > 0 {
		return "tool-augmented"
	}
	if strings.TrimSpace(assetType) != "" {
		return assetType
	}
	return "instruction"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func firstNonZero(values ...int64) int64 {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}
