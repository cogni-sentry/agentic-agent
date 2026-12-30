package adr

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/telemetry"
)

const (
	DefaultBatchDuration     = runtimecapture.DefaultBatchDuration
	DefaultRetryInterval     = 2 * time.Second
	DefaultMaxEventLines     = 250_000
	DefaultMaxLineBytes      = 4 << 20
	DefaultMaxUncompressed   = 256 << 20
	DefaultMaxCompressedSize = 64 << 20
	DefaultMaxTargets        = 64
)

type Config struct {
	Enabled              bool
	RequireGatewayPolicy bool
	GatewayPolicyEnabled bool
	BinaryPath           string
	CollectorConfig      string
	WorkDirectory        string
	TerminalID           string
	AppID                string
	TeamID               string
	BatchDuration        time.Duration
	RetryInterval        time.Duration
	MaxEventLines        int
	MaxLineBytes         int
	MaxUncompressed      int64
	MaxCompressed        int64
	MaxTargets           int
	Remote               runtimecapture.Remote
	Targets              func() []telemetry.ProcessInfo
	CollectorFactory     CollectorFactory
	LimitProcess         func(int) error
}

type CollectorReport struct {
	SelectedPIDs []int
}

type Collector interface {
	Collect(context.Context, string, time.Duration) (CollectorReport, error)
}

type CollectorFactory func() (Collector, error)

// Manager activates a management-distributed ADR binary, collects bounded
// event windows for selected AI processes, validates and compresses each
// window, and uploads it through Guard's mTLS management channel.
type Manager struct {
	config    Config
	collector Collector

	mu              sync.Mutex
	parent          context.Context
	cancel          context.CancelFunc
	loopDone        chan struct{}
	localEnabled    bool
	policyEnabled   bool
	policyRequired  bool
	enabled         bool
	running         bool
	batches         uint64
	uploaded        uint64
	empty           uint64
	lastEvents      int
	lastRaw         int64
	lastZstd        int64
	lastBatchAt     time.Time
	lastUpload      time.Time
	nextBatchAt     time.Time
	lastError       string
	lastUploadError string
	lastTargets     []int
}

func NewManager(config Config) (*Manager, error) {
	if config.BatchDuration <= 0 {
		config.BatchDuration = DefaultBatchDuration
	}
	if config.RetryInterval <= 0 {
		config.RetryInterval = DefaultRetryInterval
	}
	if config.MaxEventLines <= 0 {
		config.MaxEventLines = DefaultMaxEventLines
	}
	if config.MaxLineBytes <= 0 {
		config.MaxLineBytes = DefaultMaxLineBytes
	}
	if config.MaxCompressed <= 0 {
		config.MaxCompressed = DefaultMaxCompressedSize
	}
	if config.MaxUncompressed <= 0 {
		config.MaxUncompressed = DefaultMaxUncompressed
	}
	if config.MaxTargets <= 0 || config.MaxTargets > DefaultMaxTargets {
		config.MaxTargets = DefaultMaxTargets
	}
	if strings.TrimSpace(config.WorkDirectory) == "" {
		return nil, errors.New("ADR work directory is required")
	}
	if err := os.MkdirAll(config.WorkDirectory, 0o700); err != nil {
		return nil, fmt.Errorf("create ADR work directory: %w", err)
	}
	if config.Remote == nil {
		return nil, errors.New("ADR management remote is required")
	}
	factory := config.CollectorFactory
	if factory == nil {
		factory = func() (Collector, error) {
			return newProcessCollector(config), nil
		}
	}
	collector, err := factory()
	if err != nil {
		return nil, err
	}
	effectiveEnabled := config.Enabled
	if config.RequireGatewayPolicy {
		effectiveEnabled = effectiveEnabled && config.GatewayPolicyEnabled
	}
	return &Manager{
		config: config, collector: collector,
		localEnabled: config.Enabled, policyEnabled: config.GatewayPolicyEnabled,
		policyRequired: config.RequireGatewayPolicy, enabled: effectiveEnabled,
	}, nil
}

func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.parent = ctx
	enabled := m.enabled
	m.mu.Unlock()
	if enabled {
		_ = m.setEffectiveEnabled(true)
	}
}

func (m *Manager) SetEnabled(enabled bool) error {
	if m == nil {
		return errors.New("ADR manager is unavailable")
	}
	m.mu.Lock()
	m.localEnabled = enabled
	m.policyEnabled = enabled
	m.mu.Unlock()
	return m.reconcilePolicy()
}

func (m *Manager) SetGatewayPolicy(enabled, required bool) error {
	if m == nil {
		return errors.New("ADR manager is unavailable")
	}
	m.mu.Lock()
	m.policyRequired = required
	m.policyEnabled = enabled
	if required {
		m.localEnabled = enabled
	}
	m.mu.Unlock()
	return m.reconcilePolicy()
}

func (m *Manager) reconcilePolicy() error {
	m.mu.Lock()
	enabled := m.localEnabled
	if m.policyRequired {
		enabled = enabled && m.policyEnabled
	}
	m.mu.Unlock()
	return m.setEffectiveEnabled(enabled)
}

func (m *Manager) setEffectiveEnabled(enabled bool) error {
	if enabled {
		if err := m.validateCollectorAssets(); err != nil {
			m.setError(err)
			return err
		}
	}
	m.mu.Lock()
	if m.enabled == enabled {
		if !enabled || m.cancel != nil {
			m.mu.Unlock()
			return nil
		}
	}
	m.enabled = enabled
	if !enabled {
		cancel := m.cancel
		done := m.loopDone
		m.cancel = nil
		m.loopDone = nil
		m.running = false
		m.nextBatchAt = time.Time{}
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				return errors.New("timed out waiting for ADR collector to stop")
			}
		}
		return nil
	}
	parent := m.parent
	if parent == nil {
		parent = context.Background()
		m.parent = parent
	}
	loopCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	m.cancel = cancel
	m.loopDone = done
	m.lastError = ""
	m.mu.Unlock()
	go m.loop(loopCtx, done)
	return nil
}

func (m *Manager) Stop() {
	if m != nil {
		_ = m.SetEnabled(false)
	}
}

func (m *Manager) Snapshot() runtimecapture.Snapshot {
	if m == nil {
		return runtimecapture.Snapshot{State: "unavailable"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := "disabled"
	if m.enabled && m.running {
		state = "collecting"
	} else if m.enabled {
		state = "waiting"
	}
	lastError := m.lastError
	if m.lastUploadError != "" {
		if lastError == "" {
			lastError = m.lastUploadError
		} else {
			lastError += "; " + m.lastUploadError
		}
	}
	return runtimecapture.Snapshot{
		Collector: "adr", Platform: "linux", CaptureScope: "process",
		Enabled: m.enabled, LocalEnabled: m.localEnabled,
		GatewayPolicyEnabled:  m.policyEnabled,
		GatewayPolicyRequired: m.policyRequired,
		Running:               m.running, State: state,
		BatchDurationMS: m.config.BatchDuration.Milliseconds(),
		Batches:         m.batches, UploadedBatches: m.uploaded, EmptyBatches: m.empty,
		LastEventCount:        m.lastEvents,
		LastCompressedBytes:   m.lastZstd,
		LastUncompressedBytes: m.lastRaw,
		LastBatchAt:           m.lastBatchAt, LastUploadAt: m.lastUpload,
		NextBatchAt: m.nextBatchAt, LastError: lastError,
		CollectorBinaryAvailable: fileExecutable(m.config.BinaryPath),
		CollectorConfigAvailable: fileReadable(m.config.CollectorConfig),
		SelectedProcesses:        len(m.lastTargets),
		SelectedPIDs:             append([]int(nil), m.lastTargets...),
		BackendState:             state,
	}
}

func (m *Manager) RunOnce(ctx context.Context) error {
	if m == nil {
		return errors.New("ADR manager is unavailable")
	}
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return runtimecapture.ErrDisabled
	}
	m.running = true
	m.lastError = ""
	m.nextBatchAt = time.Time{}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()

	batchID := newBatchID()
	batchDir := filepath.Join(m.config.WorkDirectory, "batch-"+batchID)
	if err := os.MkdirAll(batchDir, 0o700); err != nil {
		m.setError(err)
		return err
	}
	defer os.RemoveAll(batchDir)
	rawPath := filepath.Join(batchDir, "events.jsonl")
	started := time.Now().UTC()
	report, err := m.collector.Collect(ctx, rawPath, m.config.BatchDuration)
	ended := time.Now().UTC()
	if err != nil {
		m.setError(fmt.Errorf("collect ADR events: %w", err))
		return err
	}
	m.mu.Lock()
	m.batches++
	m.lastBatchAt = ended
	m.lastTargets = append(m.lastTargets[:0], report.SelectedPIDs...)
	m.mu.Unlock()
	info, err := os.Stat(rawPath)
	if errors.Is(err, os.ErrNotExist) {
		info = nil
	} else if err != nil {
		m.setError(err)
		return err
	}
	if info != nil && info.Size() > m.config.MaxUncompressed {
		err := fmt.Errorf(
			"uncompressed ADR batch is %d bytes; limit is %d",
			info.Size(), m.config.MaxUncompressed,
		)
		m.setError(err)
		return err
	}
	if info == nil {
		m.mu.Lock()
		m.empty++
		m.lastEvents = 0
		m.lastRaw = 0
		m.lastZstd = 0
		m.mu.Unlock()
		return nil
	}
	eventCount, rawBytes, rawSHA, err := inspectJSONL(
		rawPath, m.config.MaxEventLines, m.config.MaxLineBytes,
	)
	if err != nil {
		m.setError(err)
		return err
	}
	if eventCount == 0 {
		m.mu.Lock()
		m.empty++
		m.lastEvents = 0
		m.lastRaw = 0
		m.lastZstd = 0
		m.mu.Unlock()
		return nil
	}
	zstdPath := filepath.Join(batchDir, "events.jsonl.zst")
	compressedBytes, err := compressFile(rawPath, zstdPath)
	if err != nil {
		m.setError(err)
		return err
	}
	if compressedBytes > m.config.MaxCompressed {
		err := fmt.Errorf(
			"compressed ADR batch is %d bytes; limit is %d",
			compressedBytes, m.config.MaxCompressed,
		)
		m.setError(err)
		return err
	}
	host, _ := os.Hostname()
	metadata := protocol.ADRBatchMetadata{
		BatchID: batchID, TerminalID: m.config.TerminalID,
		AppID: m.config.AppID, TeamID: m.config.TeamID, Host: host,
		EventCount: eventCount, UncompressedBytes: rawBytes,
		CompressedBytes: compressedBytes, SHA256: rawSHA,
		StartedAt: started, EndedAt: ended,
	}
	uploadCtx, cancel := context.WithTimeout(ctx, m.config.BatchDuration+2*time.Minute)
	defer cancel()
	receipt, err := m.config.Remote.UploadADRBatch(uploadCtx, metadata, zstdPath)
	m.mu.Lock()
	m.lastEvents = eventCount
	m.lastRaw = rawBytes
	m.lastZstd = compressedBytes
	m.mu.Unlock()
	if err != nil {
		m.setError(fmt.Errorf("upload ADR batch: %w", err))
		return err
	}
	if receipt.BatchID != "" && receipt.BatchID != batchID {
		err := fmt.Errorf(
			"management platform acknowledged batch %q for request %q",
			receipt.BatchID, batchID,
		)
		m.setError(err)
		return err
	}
	if receipt.Status != "" && receipt.Status != protocol.ADRBatchStatusPending {
		err := fmt.Errorf(
			"management platform returned unexpected ADR batch status %q",
			receipt.Status,
		)
		m.setError(err)
		return err
	}
	if receipt.Events != 0 && receipt.Events != eventCount {
		err := fmt.Errorf(
			"management platform acknowledged %d events for a %d-event batch",
			receipt.Events, eventCount,
		)
		m.setError(err)
		return err
	}
	m.mu.Lock()
	m.uploaded++
	m.lastUpload = time.Now().UTC()
	m.lastUploadError = ""
	m.mu.Unlock()
	return nil
}

func (m *Manager) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		if ctx.Err() != nil {
			return
		}
		err := m.RunOnce(ctx)
		if err != nil && ctx.Err() == nil &&
			!errors.Is(err, runtimecapture.ErrDisabled) {
			log.Printf("ADR collector: %v", err)
		}
		delay := m.config.BatchDuration
		if err != nil {
			delay = m.config.RetryInterval
		}
		m.mu.Lock()
		m.nextBatchAt = time.Now().Add(delay)
		stillEnabled := m.enabled
		m.mu.Unlock()
		if !stillEnabled {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *Manager) validateCollectorAssets() error {
	if !fileExecutable(m.config.BinaryPath) {
		return fmt.Errorf(
			"ADR collector binary is not executable: %s",
			m.config.BinaryPath,
		)
	}
	if !fileReadable(m.config.CollectorConfig) {
		return fmt.Errorf(
			"ADR collector config is not readable: %s",
			m.config.CollectorConfig,
		)
	}
	return nil
}

func (m *Manager) setError(err error) {
	if m == nil || err == nil {
		return
	}
	m.mu.Lock()
	m.lastError = err.Error()
	m.mu.Unlock()
}

type processCollector struct {
	binary     string
	config     string
	targets    func() []telemetry.ProcessInfo
	maxTargets int
	limit      func(int) error
}

func newProcessCollector(config Config) *processCollector {
	return &processCollector{
		binary: config.BinaryPath, config: config.CollectorConfig,
		targets: config.Targets, maxTargets: config.MaxTargets,
		limit: config.LimitProcess,
	}
}

func (c *processCollector) Collect(
	ctx context.Context,
	output string,
	duration time.Duration,
) (CollectorReport, error) {
	var report CollectorReport
	targets := normalizeTargets(c.selectedTargets(), c.maxTargets)
	report.SelectedPIDs = make([]int, 0, len(targets))
	for _, target := range targets {
		report.SelectedPIDs = append(report.SelectedPIDs, target.PID)
	}
	if len(targets) == 0 {
		timer := time.NewTimer(duration)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return report, ctx.Err()
		}
		return report, os.WriteFile(output, nil, 0o600)
	}
	seconds := int64(duration.Round(time.Second) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	args := []string{"collect", "--config", c.config}
	for _, target := range targets {
		args = append(args, "--pid", strconv.Itoa(target.PID))
	}
	args = append(
		args,
		"--file", output,
		"--no-unix-socket",
		"--entry-only",
		"--duration-secs", strconv.FormatInt(seconds, 10),
	)
	command := exec.CommandContext(ctx, c.binary, args...)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return report, fmt.Errorf("start ADR collector: %w", err)
	}
	if c.limit != nil {
		if err := c.limit(command.Process.Pid); err != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
			return report, fmt.Errorf("limit ADR collector CPU: %w", err)
		}
	}
	if err := command.Wait(); err != nil {
		return report, fmt.Errorf(
			"collect ADR targets: %w: %s",
			err, strings.TrimSpace(stderr.String()),
		)
	}
	return report, nil
}

func (c *processCollector) selectedTargets() []telemetry.ProcessInfo {
	if c == nil || c.targets == nil {
		return nil
	}
	return c.targets()
}

func normalizeTargets(
	input []telemetry.ProcessInfo,
	maxTargets int,
) []telemetry.ProcessInfo {
	seen := make(map[int]struct{})
	result := make([]telemetry.ProcessInfo, 0, len(input))
	for _, target := range input {
		if target.PID <= 0 {
			continue
		}
		if _, exists := seen[target.PID]; exists {
			continue
		}
		seen[target.PID] = struct{}{}
		result = append(result, target)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].PID < result[j].PID
	})
	if maxTargets > 0 && len(result) > maxTargets {
		result = result[:maxTargets]
	}
	return result
}

func inspectJSONL(path string, maxEvents, maxLineBytes int) (
	int, int64, string, error,
) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, "", err
	}
	defer file.Close()
	hasher := sha256.New()
	reader := bufio.NewReaderSize(file, 64<<10)
	var rawBytes int64
	events := 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			rawBytes += int64(len(line))
			_, _ = hasher.Write(line)
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				if len(line) > maxLineBytes {
					return 0, 0, "", fmt.Errorf(
						"ADR event line exceeds %d bytes", maxLineBytes,
					)
				}
				if !json.Valid([]byte(trimmed)) {
					return 0, 0, "", errors.New(
						"ADR output contains invalid JSON",
					)
				}
				events++
				if events > maxEvents {
					return 0, 0, "", fmt.Errorf(
						"ADR batch exceeds %d events", maxEvents,
					)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return 0, 0, "", readErr
		}
	}
	return events, rawBytes, hex.EncodeToString(hasher.Sum(nil)), nil
}

func compressFile(source, target string) (int64, error) {
	input, err := os.Open(source)
	if err != nil {
		return 0, err
	}
	defer input.Close()
	output, err := os.CreateTemp(
		filepath.Dir(target), "."+filepath.Base(target)+".tmp-*",
	)
	if err != nil {
		return 0, err
	}
	tempPath := output.Name()
	defer os.Remove(tempPath)
	writer, err := zstd.NewWriter(
		output,
		zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderLevel(zstd.SpeedDefault),
	)
	if err != nil {
		_ = output.Close()
		return 0, err
	}
	_, copyErr := io.Copy(writer, input)
	closeErr := writer.Close()
	fileCloseErr := output.Close()
	if copyErr != nil {
		return 0, copyErr
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if fileCloseErr != nil {
		return 0, fileCloseErr
	}
	if err := os.Rename(tempPath, target); err != nil {
		return 0, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func fileExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0
}

func fileReadable(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

func newBatchID() string {
	var data [12]byte
	if _, err := rand.Read(data[:]); err == nil {
		return time.Now().UTC().Format("20060102T150405.000000000Z") +
			"-" + hex.EncodeToString(data[:])
	}
	return strconv.FormatInt(time.Now().UnixNano(), 10)
}
