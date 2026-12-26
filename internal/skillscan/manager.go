package skillscan

import (
	"archive/tar"
	"archive/zip"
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

var ErrThirdPartyEngineManaged = errors.New("已接入管理平台，不能配置第三方 Skill 扫描引擎")

var ErrThirdPartyEngineNotConfigured = errors.New("请先配置第三方 Skill 扫描引擎")

type Remote interface {
	SkillScanPolicy(context.Context, string) (protocol.SkillScanPolicy, error)
	SkillScanCommands(context.Context, string) ([]protocol.SkillScanCommand, error)
	UploadSkillArchive(context.Context, protocol.SkillScanResult, string) (protocol.SkillScanResult, error)
	ReportSkillScanStatus(context.Context, protocol.SkillScanStatusUpdate) error
}

type State struct {
	SkillID         string                     `json:"skill_id"`
	Path            string                     `json:"path"`
	Digest          string                     `json:"digest,omitempty"`
	Status          string                     `json:"status"`
	RiskLevel       string                     `json:"risk_level,omitempty"`
	RiskScore       int                        `json:"risk_score,omitempty"`
	Summary         string                     `json:"summary,omitempty"`
	UnitDescription string                     `json:"unit_description,omitempty"`
	Error           string                     `json:"error,omitempty"`
	Message         string                     `json:"message,omitempty"`
	Retryable       bool                       `json:"retryable,omitempty"`
	Engine          string                     `json:"engine,omitempty"`
	ScanID          string                     `json:"scan_id,omitempty"`
	BranchID        string                     `json:"branch_id,omitempty"`
	Source          string                     `json:"source,omitempty"`
	CacheHit        bool                       `json:"cache_hit,omitempty"`
	Confidence      *float64                   `json:"primary_confidence,omitempty"`
	Alerts          []telemetry.SkillScanAlert `json:"alerts,omitempty"`
	Stats           *telemetry.SkillScanStats  `json:"stats,omitempty"`
	RetryAt         *time.Time                 `json:"retry_at,omitempty"`
	RequestID       string                     `json:"request_id,omitempty"`
	ArchiveBytes    int64                      `json:"archive_bytes,omitempty"`
	UpdatedAt       time.Time                  `json:"updated_at"`
	ScannedAt       *time.Time                 `json:"scanned_at,omitempty"`
}

type Manager struct {
	store            *telemetry.Store
	remote           Remote
	terminalID       string
	statePath        string
	engineConfigPath string
	archiveDir       string
	interval         time.Duration
	autoLimit        int64
	syncTimeout      time.Duration
	mu               sync.Mutex
	states           map[string]State
	reported         map[string]string
	lastSync         time.Time
	lastError        string
	engineEndpoint   string
	engine           engineScanner
	rateLimited      bool
	retryAt          *time.Time
	rateLimitMessage string
	engineLastError  string
	manualScanID     string
	wake             chan struct{}
	scanCancelMu     sync.Mutex
	scanCancel       context.CancelFunc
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
	manager := &Manager{
		store: store, remote: remote, terminalID: terminalID, statePath: statePath,
		engineConfigPath: filepath.Join(filepath.Dir(statePath), "skill-scan-engine.json"),
		archiveDir:       filepath.Join(filepath.Dir(statePath), ".tmp"),
		interval:         interval, autoLimit: autoLimit, syncTimeout: DefaultSyncTimeout,
		states: states, reported: make(map[string]string, len(states)),
		wake: make(chan struct{}, 1),
	}
	if config, loadErr := loadEngineConfig(manager.engineConfigPath); loadErr != nil {
		manager.engineLastError = loadErr.Error()
	} else if config.Endpoint != "" {
		client, clientErr := newEngineClient(config.Endpoint)
		if clientErr != nil {
			manager.engineLastError = clientErr.Error()
		} else {
			manager.engineEndpoint = config.Endpoint
			manager.engine = client
			manager.manualScanID = config.ManualScanID
		}
	}
	return manager, nil
}

func (m *Manager) Start(ctx context.Context) {
	go m.loop(ctx)
}

func (m *Manager) EngineView() telemetry.SkillScanEngine {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.engineSnapshotLocked()
}

func (m *Manager) ConfigureEngine(endpoint string) (telemetry.SkillScanEngine, error) {
	if m.managementConfigured() {
		return m.EngineView(), ErrThirdPartyEngineManaged
	}
	canonical, err := NormalizeEngineEndpoint(endpoint)
	if err != nil {
		return telemetry.SkillScanEngine{}, err
	}
	var scanner engineScanner
	if canonical != "" {
		scanner, err = newEngineClient(canonical)
		if err != nil {
			return telemetry.SkillScanEngine{}, err
		}
	}
	// A third-party scan may legitimately run for ten minutes. Cancel the
	// in-flight HTTP request so changing or disabling the engine does not
	// leave the settings control blocked for the whole scan timeout.
	m.cancelActiveScan()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := saveEngineConfig(m.engineConfigPath, engineConfig{Endpoint: canonical}); err != nil {
		return m.engineSnapshotLocked(), fmt.Errorf("保存 Skill 扫描引擎配置: %w", err)
	}
	previousEndpoint := m.engineEndpoint
	m.engineEndpoint = canonical
	m.engine = scanner
	m.engineLastError = ""
	m.lastError = ""
	m.manualScanID = ""
	m.rateLimited = false
	m.retryAt = nil
	m.rateLimitMessage = ""
	if canonical != "" && canonical != previousEndpoint {
		engineID := "third_party:" + canonical
		for id, state := range m.states {
			m.states[id] = State{
				SkillID: state.SkillID, Path: state.Path, Digest: state.Digest,
				Status: "unscanned", Engine: engineID,
				UpdatedAt: time.Now().UTC(),
			}
		}
		if err := m.saveStates(); err != nil {
			m.engineLastError = err.Error()
		}
	}
	m.publish(protocol.SkillScanPolicy{
		TerminalID: m.terminalID,
		AutoScan:   false,
	}, 0)
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return m.engineSnapshotLocked(), nil
}

func (m *Manager) ScanNow() (telemetry.SkillScanEngine, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.managementConfigured() {
		return m.engineSnapshotLocked(), ErrThirdPartyEngineManaged
	}
	if m.engine == nil || m.engineEndpoint == "" {
		return m.engineSnapshotLocked(), ErrThirdPartyEngineNotConfigured
	}
	if m.manualScanID == "" {
		requestID := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
		if err := saveEngineConfig(m.engineConfigPath, engineConfig{
			Endpoint: m.engineEndpoint, ManualScanID: requestID,
		}); err != nil {
			return m.engineSnapshotLocked(), fmt.Errorf("保存 Skill 手动扫描请求: %w", err)
		}
		m.manualScanID = requestID
		m.lastError = ""
		m.publish(protocol.SkillScanPolicy{TerminalID: m.terminalID}, 0)
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
	return m.engineSnapshotLocked(), nil
}

func (m *Manager) setActiveScanCancel(cancel context.CancelFunc) {
	m.scanCancelMu.Lock()
	m.scanCancel = cancel
	m.scanCancelMu.Unlock()
}

func (m *Manager) clearActiveScanCancel() {
	m.scanCancelMu.Lock()
	m.scanCancel = nil
	m.scanCancelMu.Unlock()
}

func (m *Manager) cancelActiveScan() {
	m.scanCancelMu.Lock()
	cancel := m.scanCancel
	m.scanCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *Manager) nextRetryAt() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retryAt == nil || !m.rateLimited {
		return time.Time{}, false
	}
	return *m.retryAt, true
}

func (m *Manager) loop(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	case <-m.wake:
	}
	for {
		m.Sync(ctx)
		delay := m.interval
		if retryAt, ok := m.nextRetryAt(); ok {
			untilRetry := time.Until(retryAt)
			if untilRetry <= 0 {
				untilRetry = 100 * time.Millisecond
			}
			if untilRetry < delay {
				delay = untilRetry
			}
		}
		timer.Reset(delay)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-m.wake:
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
		if m.engine != nil && m.engineEndpoint != "" {
			m.setActiveScanCancel(cancel)
			defer m.clearActiveScanCancel()
			m.syncThirdParty(syncCtx, started)
			return
		}
		m.syncLocalInventory(started)
		return
	}
	m.rateLimited = false
	m.retryAt = nil
	m.rateLimitMessage = ""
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
		changed := !found || previous.Digest != digest ||
			(previous.Engine != "" && previous.Engine != "management_platform")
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
		previous.UnitDescription = result.Message
		previous.Error = ""
		previous.Message = ""
		previous.Retryable = false
		previous.RetryAt = nil
		previous.Engine = "management_platform"
		previous.ScanID = ""
		previous.BranchID = ""
		previous.Source = ""
		previous.CacheHit = result.ArchiveCached
		previous.Confidence = nil
		previous.Alerts = platformFindings(result.Findings)
		previous.Stats = nil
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
		if state.Status == "rate_limited" {
			state.Status = "unscanned"
			state.Message = ""
			state.RetryAt = nil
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
	m.rateLimited = false
	m.retryAt = nil
	m.rateLimitMessage = ""
	m.publish(protocol.SkillScanPolicy{TerminalID: m.terminalID, AutoScan: false}, time.Since(started))
}

func (m *Manager) syncThirdParty(ctx context.Context, started time.Time) {
	policy := protocol.SkillScanPolicy{TerminalID: m.terminalID, AutoScan: false}
	m.lastError = ""
	engineID := "third_party:" + m.engineEndpoint
	manualScanID := m.manualScanID
	skills := flattenSkills(m.store.Assets(), m.terminalID)
	current := make(map[string]bool, len(skills))
	for _, skill := range skills {
		current[skill.ID] = true
	}
	for id := range m.states {
		if !current[id] {
			delete(m.states, id)
		}
	}
	if manualScanID == "" {
		m.syncThirdPartyInventoryLocked(policy, engineID, skills, started)
		return
	}
	for _, skill := range skills {
		if ctx.Err() != nil {
			m.lastError = "skill scan cycle deadline reached; remaining skills stay pending"
			m.publishProgress(policy, started)
			return
		}
		digest, err := digestSkill(skill.Path)
		if err != nil {
			m.record(skill, State{
				SkillID: skill.ID, Path: skill.Path, Status: "error",
				Error: err.Error(), Engine: engineID, RequestID: manualScanID,
			})
			m.publishProgress(policy, started)
			continue
		}
		previous, found := m.states[skill.ID]
		if !found || previous.Digest != digest || previous.Engine != engineID {
			previous = State{
				SkillID: skill.ID, Path: skill.Path, Digest: digest,
				Status: "unscanned", Engine: engineID,
			}
		}
		previous.Path = skill.Path
		previous.UpdatedAt = time.Now().UTC()
		if previous.RequestID == manualScanID {
			m.states[skill.ID] = previous
			continue
		}
		if previous.Status == "rate_limited" && previous.RetryAt != nil {
			if previous.RetryAt.After(time.Now().UTC()) {
				retryAt := previous.RetryAt.UTC()
				m.rateLimited = true
				m.retryAt = &retryAt
				m.rateLimitMessage = firstNonEmpty(previous.Message, "扫描引擎限速，等待自动重试")
				m.publishProgress(policy, started)
				return
			}
			previous.Status = "unscanned"
			previous.Message = ""
			previous.RetryAt = nil
			previous.Retryable = false
		}
		if previous.Status == "error" {
			previous.Status = "unscanned"
			previous.Error = ""
			previous.Retryable = false
			previous.UpdatedAt = time.Now().UTC()
		}

		archivePath, size, _, archiveErr := archiveSkillZip(
			skill.Path, ThirdPartyMaxArchiveBytes, m.archiveDir,
		)
		if archiveErr != nil {
			status := "error"
			message := archiveErr.Error()
			if errors.Is(archiveErr, ErrArchiveTooLarge) {
				status = "too_large"
				message = "Skill 压缩包超过第三方扫描引擎 50 MiB 上限"
			}
			previous.Status = status
			previous.Error = message
			previous.Message = ""
			previous.Retryable = false
			previous.RetryAt = nil
			previous.RequestID = manualScanID
			previous.UpdatedAt = time.Now().UTC()
			m.states[skill.ID] = previous
			m.publishProgress(policy, started)
			continue
		}

		previous.Status = "scanning"
		previous.ArchiveBytes = size
		previous.Error = ""
		previous.Message = ""
		previous.Retryable = false
		previous.RetryAt = nil
		previous.UpdatedAt = time.Now().UTC()
		m.states[skill.ID] = previous
		m.rateLimited = false
		m.retryAt = nil
		m.rateLimitMessage = ""
		m.engineLastError = ""
		m.publishProgress(policy, started)

		result, scanErr := m.engine.Scan(ctx, archivePath, skill.Name)
		removeSkillArchive(archivePath)
		if scanErr != nil {
			var rateLimited *RateLimitedError
			if errors.As(scanErr, &rateLimited) {
				retryAt := rateLimited.RetryAt.UTC()
				previous.Status = "rate_limited"
				previous.Error = ""
				previous.Message = rateLimited.Error()
				previous.Retryable = true
				previous.RetryAt = &retryAt
				previous.UpdatedAt = time.Now().UTC()
				m.states[skill.ID] = previous
				m.rateLimited = true
				m.retryAt = &retryAt
				m.rateLimitMessage = rateLimited.Error()
				m.publishProgress(policy, started)
				return
			}
			if ctx.Err() != nil {
				previous.Status = "unscanned"
				previous.Error = ""
				previous.Message = ""
				previous.Retryable = false
				previous.RetryAt = nil
				previous.UpdatedAt = time.Now().UTC()
				m.states[skill.ID] = previous
				m.publishProgress(policy, started)
				return
			}
			retryable := false
			var requestErr *engineRequestError
			if errors.As(scanErr, &requestErr) {
				retryable = requestErr.Retryable
			}
			previous.Status = "error"
			previous.Error = scanErr.Error()
			previous.Message = ""
			previous.Retryable = retryable
			previous.RetryAt = nil
			previous.RequestID = manualScanID
			previous.UpdatedAt = time.Now().UTC()
			m.states[skill.ID] = previous
			m.engineLastError = scanErr.Error()
			m.publishProgress(policy, started)
			continue
		}

		scannedAt := time.Now().UTC()
		previous.Status = result.Status
		previous.Engine = engineID
		previous.ScanID = result.ScanID
		previous.BranchID = result.BranchID
		previous.Source = firstNonEmpty(result.Source, safeEngineFilename(skill.Name))
		previous.CacheHit = result.CacheHit
		previous.RiskLevel = result.RiskLevel
		previous.RiskScore = 0
		previous.Confidence = result.Confidence
		previous.Summary = firstNonEmpty(result.Conclusion, result.UnitDescription)
		previous.UnitDescription = result.UnitDescription
		previous.Alerts = append([]telemetry.SkillScanAlert(nil), result.Alerts...)
		previous.Stats = result.Stats
		previous.Error = ""
		previous.Message = ""
		previous.Retryable = false
		previous.RetryAt = nil
		previous.RequestID = manualScanID
		previous.ArchiveBytes = size
		if result.Status == "failed" {
			previous.Error = firstNonEmpty(result.Conclusion, "第三方扫描引擎未完成扫描")
			previous.ScannedAt = nil
		} else {
			previous.ScannedAt = &scannedAt
		}
		previous.UpdatedAt = scannedAt
		m.states[skill.ID] = previous
		m.publishProgress(policy, started)
	}
	configErr := m.finishManualScanLocked(manualScanID, skills)
	if configErr != nil {
		m.lastError = configErr.Error()
		log.Printf("persist completed Skill manual scan: %v", configErr)
	}
	if err := m.saveStates(); err != nil {
		m.lastError = err.Error()
		log.Printf("persist skill scan state: %v", err)
		return
	}
	m.lastSync = time.Now().UTC()
	if configErr == nil {
		m.lastError = ""
	}
	m.publish(policy, time.Since(started))
}

func (m *Manager) syncThirdPartyInventoryLocked(
	policy protocol.SkillScanPolicy,
	engineID string,
	skills []skillRef,
	started time.Time,
) {
	for _, skill := range skills {
		previous, found := m.states[skill.ID]
		if !found || previous.Engine != engineID {
			previous = State{
				SkillID: skill.ID, Path: skill.Path,
				Status: "unscanned", Engine: engineID,
			}
		}
		if previous.Status == "scanning" || previous.Status == "rate_limited" {
			previous = State{
				SkillID: skill.ID, Path: skill.Path,
				Status: "unscanned", Engine: engineID,
			}
		}
		previous.Path = skill.Path
		previous.UpdatedAt = time.Now().UTC()
		m.states[skill.ID] = previous
	}
	if err := m.saveStates(); err != nil {
		m.lastError = err.Error()
		log.Printf("persist manual Skill scan inventory: %v", err)
		return
	}
	m.lastSync = time.Now().UTC()
	m.lastError = ""
	m.rateLimited = false
	m.retryAt = nil
	m.rateLimitMessage = ""
	m.publish(policy, time.Since(started))
}

func (m *Manager) finishManualScanLocked(manualScanID string, skills []skillRef) error {
	for _, skill := range skills {
		state, found := m.states[skill.ID]
		if !found || state.RequestID != manualScanID {
			return nil
		}
	}
	if m.manualScanID != manualScanID {
		return nil
	}
	m.manualScanID = ""
	if err := saveEngineConfig(m.engineConfigPath, engineConfig{Endpoint: m.engineEndpoint}); err != nil {
		m.manualScanID = manualScanID
		return err
	}
	return nil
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
		Findings:     platformProtocolFindings(state.Alerts),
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
	findings, _ := json.Marshal(update.Findings)
	return strings.Join([]string{
		update.Digest, update.Status, update.RiskLevel,
		fmt.Sprint(update.RiskScore), update.Summary, update.Error,
		fmt.Sprint(update.ArchiveBytes), scannedAt, string(findings),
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
	snapshot.Engine = m.engineSnapshotLocked()
	for _, state := range m.states {
		item := telemetry.SkillScanItem{
			SkillID: state.SkillID, Path: state.Path, Digest: state.Digest,
			Status: state.Status, RiskLevel: state.RiskLevel, RiskScore: state.RiskScore,
			Summary: state.Summary, UnitDescription: state.UnitDescription,
			Error: state.Error, Message: state.Message, Engine: state.Engine,
			ScanID: state.ScanID, BranchID: state.BranchID, Source: state.Source,
			CacheHit: state.CacheHit, Confidence: state.Confidence,
			Alerts: append([]telemetry.SkillScanAlert(nil), state.Alerts...),
			Stats:  state.Stats, UpdatedAt: state.UpdatedAt, ScannedAt: state.ScannedAt,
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
		case "error", "failed":
			snapshot.Errors++
		default:
			snapshot.Pending++
		}
	}
	sort.Slice(snapshot.Items, func(i, j int) bool { return snapshot.Items[i].Path < snapshot.Items[j].Path })
	m.store.SetSkillScanSnapshot(snapshot)
}

func (m *Manager) managementConfigured() bool {
	state, ok := m.remote.(interface{ ManagementConfigured() bool })
	if !ok {
		return true
	}
	return state.ManagementConfigured()
}

func (m *Manager) engineSnapshotLocked() telemetry.SkillScanEngine {
	management := m.managementConfigured()
	engine := telemetry.SkillScanEngine{
		ManagementConfigured: management,
		Configured:           !management && m.engine != nil && m.engineEndpoint != "",
		LastError:            m.engineLastError,
	}
	if !management && engine.Configured {
		engine.Endpoint = m.engineEndpoint
		engine.ManualScanPending = m.manualScanID != ""
		engine.RateLimited = m.rateLimited
		engine.RetryAt = m.retryAt
		engine.Message = m.rateLimitMessage
	}
	return engine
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

type engineConfig struct {
	Endpoint     string `json:"endpoint"`
	ManualScanID string `json:"manual_scan_id,omitempty"`
}

func loadEngineConfig(path string) (engineConfig, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return engineConfig{}, nil
	}
	if err != nil {
		return engineConfig{}, fmt.Errorf("读取第三方 Skill 扫描引擎配置: %w", err)
	}
	var config engineConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return engineConfig{}, fmt.Errorf("解析第三方 Skill 扫描引擎配置: %w", err)
	}
	endpoint, err := NormalizeEngineEndpoint(config.Endpoint)
	if err != nil {
		return engineConfig{}, err
	}
	config.Endpoint = endpoint
	return config, nil
}

func saveEngineConfig(path string, config engineConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

func platformFindings(findings []protocol.SkillScanFinding) []telemetry.SkillScanAlert {
	if len(findings) == 0 {
		return nil
	}
	alerts := make([]telemetry.SkillScanAlert, 0, len(findings))
	for _, finding := range findings {
		alerts = append(alerts, telemetry.SkillScanAlert{
			Severity:       finding.Severity,
			Description:    finding.Title,
			Evidence:       strings.Join(finding.Evidence, "\n"),
			Recommendation: finding.Recommendation,
		})
	}
	return alerts
}

func platformProtocolFindings(alerts []telemetry.SkillScanAlert) []protocol.SkillScanFinding {
	if len(alerts) == 0 {
		return nil
	}
	findings := make([]protocol.SkillScanFinding, 0, len(alerts))
	for _, alert := range alerts {
		if alert.Description == "" && alert.Evidence == "" {
			continue
		}
		var evidence []string
		if alert.Evidence != "" {
			evidence = strings.Split(alert.Evidence, "\n")
		}
		findings = append(findings, protocol.SkillScanFinding{
			Title:          alert.Description,
			Severity:       alert.Severity,
			Evidence:       evidence,
			Recommendation: alert.Recommendation,
		})
	}
	return findings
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

func archiveSkillZip(skillFile string, limit int64, requestedTempDir ...string) (string, int64, string, error) {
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
	file, err := os.CreateTemp(tempDir, "agenticguard-skill-*.zip")
	if err != nil {
		return "", 0, "", err
	}
	_ = file.Chmod(0o600)
	path := file.Name()
	cleanup := func(err error) (string, int64, string, error) {
		_ = file.Close()
		_ = os.Remove(path)
		return "", 0, "", err
	}
	limitWriter := &limitedWriter{writer: file, limit: limit}
	hash := sha256.New()
	zipWriter := zip.NewWriter(io.MultiWriter(limitWriter, hash))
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
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relative)
		header.Method = zip.Deflate
		writer, err := zipWriter.CreateHeader(header)
		if err != nil {
			return err
		}
		source, err := os.Open(current)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(writer, io.LimitReader(source, info.Size()+1))
		closeErr := source.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if err != nil {
		_ = zipWriter.Close()
		if errors.Is(err, ErrArchiveTooLarge) {
			return cleanup(ErrArchiveTooLarge)
		}
		return cleanup(err)
	}
	if err := zipWriter.Close(); err != nil {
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
