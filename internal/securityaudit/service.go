package securityaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"agentic-agent/internal/sandbox"
)

const (
	maxAuditMessageRunes  = 8 << 20
	maxAuditMessages      = 24
	healthProbeInterval   = 60 * time.Second
	healthProbeTimeout    = 15 * time.Second
	defaultStateRetention = DefaultStateRetentionDays * 24 * time.Hour
	maxInMemoryResults    = 1000
	maxSummaryResults     = 10000
	maxAuditJobAttempts   = 3
)

type auditSummaryRepository interface {
	LoadSecurityAuditSummaries(sessionID string, limit int) ([]AuditResult, error)
	LoadSecurityAudit(id string) (AuditResult, bool, error)
}

// auditSnapshotRepository exposes the newest complete conversation snapshots.
// It is optional so alternative repositories and tests keep the legacy full
// load behavior.
type auditSnapshotRepository interface {
	LoadSecurityAuditSnapshots(sessionID string, limit int) ([]AuditResult, error)
}

type contentObjectPruner interface {
	PruneSecurityAuditContentObjects(time.Time) (int64, error)
}

var (
	safeEngineSessionID         = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	evidenceMessageIndexPattern = regexp.MustCompile(`^msg-(\d+)(?:-|$)`)
)

type Service struct {
	repo                   Repository
	jobRepo                AuditJobRepository
	factory                EngineFactory
	onRisk                 func(RiskEvent)
	ctx                    context.Context
	cancel                 context.CancelFunc
	jobs                   chan Job
	reauditJobs            chan Job
	done                   chan struct{}
	workerMu               sync.Mutex
	workerCount            int
	workers                sync.WaitGroup
	healthWake             chan struct{}
	healthWG               sync.WaitGroup
	cacheWG                sync.WaitGroup
	historyRepo            HistorySummaryRepository
	historyWake            chan struct{}
	historyWG              sync.WaitGroup
	historyDispatchWG      sync.WaitGroup
	historyMu              sync.Mutex
	historyTurns           map[string]int
	historyTokens          map[string]int
	historyPendingMessages map[string][]Message
	historyPendingGroups   map[string][]string
	historySeen            map[string]bool
	historyLastSummary     map[string]time.Time
	historyCalls           atomic.Uint64
	historyFailures        atomic.Uint64
	sessionMu              sync.Mutex
	sessionSeq             map[string]*sync.Mutex
	sourceMessageMu        sync.Mutex
	sourceMessages         map[string][]Message
	sourceFingerprints     map[string][]string
	sourceStateRepo        AuditSourceStateRepository
	attemptMu              sync.Mutex
	jobAttempts            map[string]int
	policies               sync.Map
	blockedSessions        sync.Map
	actionCache            *actionCache
	qdrantMu               sync.Mutex
	qdrantDims             map[string]int
	seedMu                 sync.Mutex
	semanticCacheMu        sync.Mutex
	semanticDetails        map[string]semanticCacheDetailCacheEntry

	engineUse         sync.RWMutex
	mu                sync.RWMutex
	engine            Engine
	config            Config
	engineError       string
	closed            bool
	processed         atomic.Uint64
	failed            atomic.Uint64
	statisticsVersion atomic.Int64
	statisticsAtNanos atomic.Int64
	resultsMu         sync.RWMutex
	results           []AuditResult
	availability      string
	lastProbeAt       time.Time
	lastProbeSuccess  time.Time
	probeLatencyMS    int64
	probeFailures     int
	recoveredJobs     atomic.Uint64
	admissionRejected atomic.Uint64
	persistQueue      chan auditPersistRequest
	persistWG         sync.WaitGroup
}

func NewService(
	parent context.Context,
	repo Repository,
	factory EngineFactory,
	config Config,
	onRisk func(RiskEvent),
) (*Service, error) {
	if repo == nil {
		return nil, errors.New("security audit repository is required")
	}
	if factory == nil {
		return nil, errors.New("security audit engine factory is required")
	}
	config = NormalizeConfig(config)
	auditContext, cancelAudit := context.WithCancel(parent)
	service := &Service{
		repo:                   repo,
		factory:                factory,
		onRisk:                 onRisk,
		ctx:                    auditContext,
		cancel:                 cancelAudit,
		jobs:                   make(chan Job, config.AuditQueueCapacity),
		reauditJobs:            make(chan Job, max(64, config.AuditQueueCapacity/4)),
		done:                   make(chan struct{}),
		healthWake:             make(chan struct{}, 1),
		historyWake:            make(chan struct{}, 1),
		historyTurns:           make(map[string]int),
		historyTokens:          make(map[string]int),
		historyPendingMessages: make(map[string][]Message),
		historyPendingGroups:   make(map[string][]string),
		historySeen:            make(map[string]bool),
		historyLastSummary:     make(map[string]time.Time),
		sessionSeq:             make(map[string]*sync.Mutex),
		sourceMessages:         make(map[string][]Message),
		sourceFingerprints:     make(map[string][]string),
		jobAttempts:            make(map[string]int),
		actionCache:            newActionCache(),
		qdrantDims:             make(map[string]int),
		config:                 config,
		availability:           configuredStatus(config.Enabled),
	}
	service.jobRepo, _ = repo.(AuditJobRepository)
	service.historyRepo, _ = repo.(HistorySummaryRepository)
	service.sourceStateRepo, _ = repo.(AuditSourceStateRepository)
	service.startAuditPersister()
	if err := service.reloadEngineLocked(config); err != nil {
		service.engineError = err.Error()
	}
	service.ensureWorkersLocked(config.AuditWorkers)
	if err := service.restoreAuditJobs(); err != nil {
		service.workerMu.Lock()
		service.workerCount = 0
		service.workerMu.Unlock()
		service.cancel()
		close(service.done)
		service.workers.Wait()
		service.stopAuditPersister()
		return nil, fmt.Errorf("restore security audit jobs: %w", err)
	}
	service.healthWG.Add(1)
	go service.healthMonitor()
	service.cacheWG.Add(1)
	go service.cacheRetentionLoop()
	service.cacheWG.Add(1)
	go func() {
		defer service.cacheWG.Done()
		service.seedBuiltinActions(context.Background(), config)
	}()
	service.startHistorySummaryDispatcher()
	service.requestHealthCheck()
	go func() {
		<-parent.Done()
		_ = service.Close()
	}()
	return service, nil
}

func (s *Service) restoreAuditJobs() error {
	if s == nil || s.jobRepo == nil {
		return nil
	}
	_ = s.jobRepo.DeleteFinishedSecurityAuditJobsBefore(time.Now().UTC().Add(-24 * time.Hour))
	jobs, err := s.jobRepo.LoadRecoverableSecurityAuditJobs(AuditJobQueueCapacity)
	if err != nil {
		return err
	}
	for _, persisted := range jobs {
		if persisted.Attempts >= maxAuditJobAttempts {
			continue
		}
		if persisted.Status == JobStatusRunning {
			if err := s.jobRepo.UpdateSecurityAuditJob(
				persisted.ID,
				JobStatusPending,
				"recovered after platform restart",
			); err != nil {
				return fmt.Errorf("reset running job %s for recovery: %w", persisted.ID, err)
			}
			persisted.Status = JobStatusPending
		} else if persisted.Status == JobStatusFailed {
			if err := s.jobRepo.UpdateSecurityAuditJob(
				persisted.ID,
				JobStatusPending,
				"retrying transient failure after platform restart",
			); err != nil {
				return fmt.Errorf("reset failed job %s for recovery: %w", persisted.ID, err)
			}
			persisted.Status = JobStatusPending
		}
		s.setAuditAttempts(persisted.ID, persisted.Attempts)
		queue := s.jobs
		if persisted.Reaudit {
			queue = s.reauditJobs
		}
		select {
		case queue <- persisted.Job:
			s.recoveredJobs.Add(1)
		default:
			break
		}
	}
	return nil
}

// NormalizeConfig applies provider-aware operational defaults and endpoint
// expansion. Model connection fields remain empty until explicitly configured.
func NormalizeConfig(config Config) Config {
	config.Provider = NormalizeProvider(config.Provider)
	config.APIKeyHeader = strings.TrimSpace(config.APIKeyHeader)
	config.APIVersion = strings.TrimSpace(config.APIVersion)
	if config.Provider == "azure_openai" && config.APIVersion == "" {
		config.APIVersion = DefaultAzureAPIVersion
	}
	if config.Provider == "anthropic" && config.APIVersion == "" {
		config.APIVersion = DefaultAnthropicVersion
	}
	config.Endpoint = NormalizeProviderEndpoint(config.Provider, config.Endpoint, config.Model, config.APIVersion)
	if config.AuditMode != "fast" {
		config.AuditMode = "deep"
	}
	config.SinglePassAudit = true
	if config.Timeout <= 0 {
		config.Timeout = 90 * time.Second
	}
	if config.StateRetention <= 0 {
		config.StateRetention = defaultStateRetention
	}
	retentionDays := int(config.StateRetention / (24 * time.Hour))
	if retentionDays <= 0 {
		retentionDays = DefaultStateRetentionDays
	}
	if retentionDays > MaxStateRetentionDays {
		retentionDays = MaxStateRetentionDays
	}
	config.StateRetentionDays = retentionDays
	config.StateRetention = time.Duration(retentionDays) * 24 * time.Hour
	if config.AuditWorkers <= 0 {
		config.AuditWorkers = DefaultAuditWorkers
	}
	if config.AuditWorkers > MaxAuditWorkers {
		config.AuditWorkers = MaxAuditWorkers
	}
	if config.ModelConcurrency <= 0 {
		config.ModelConcurrency = DefaultModelConcurrency
	}
	if config.ModelConcurrency > MaxModelConcurrency {
		config.ModelConcurrency = MaxModelConcurrency
	}
	if config.SummaryConcurrency <= 0 {
		config.SummaryConcurrency = DefaultSummaryConcurrency
	}
	if config.SummaryConcurrency > MaxSummaryConcurrency {
		config.SummaryConcurrency = MaxSummaryConcurrency
	}
	if config.SummaryConcurrency > config.ModelConcurrency {
		config.SummaryConcurrency = config.ModelConcurrency
	}
	if config.AuditQueueCapacity <= 0 {
		config.AuditQueueCapacity = AuditJobQueueCapacity
	}
	if config.AuditQueueCapacity < AuditJobQueueCapacity {
		config.AuditQueueCapacity = AuditJobQueueCapacity
	}
	if config.AuditQueueCapacity > MaxAuditJobQueueCapacity {
		config.AuditQueueCapacity = MaxAuditJobQueueCapacity
	}
	if config.AuditQueueHighWatermark <= 0 {
		config.AuditQueueHighWatermark = DefaultAuditQueueWatermark
	}
	if config.AuditQueueHighWatermark > 100 {
		config.AuditQueueHighWatermark = 100
	}
	if config.AuditInputCharBudget <= 0 {
		config.AuditInputCharBudget = DefaultAuditInputCharBudget
	}
	if config.AuditInputCharBudget > MaxAuditInputCharBudget {
		config.AuditInputCharBudget = MaxAuditInputCharBudget
	}
	if config.AuditMessageCharBudget <= 0 {
		config.AuditMessageCharBudget = DefaultAuditMessageCharBudget
	}
	if config.AuditMessageCharBudget > config.AuditInputCharBudget {
		config.AuditMessageCharBudget = config.AuditInputCharBudget
	}
	if config.SummaryTokenThreshold <= 0 {
		config.SummaryTokenThreshold = DefaultSummaryTokenThreshold
	}
	if config.SummaryTurnThreshold <= 0 {
		config.SummaryTurnThreshold = DefaultSummaryTurnThreshold
	}
	if config.SummaryHistoryLimit <= 20 {
		config.SummaryHistoryLimit = DefaultSummaryHistoryLimit
	}
	if config.SummaryHistorySetTokenBudget <= 0 {
		config.SummaryHistorySetTokenBudget = DefaultHistorySummarySetTokenBudget
	}
	if config.SummaryMinIntervalSeconds <= 0 {
		config.SummaryMinIntervalSeconds = DefaultSummaryMinIntervalSeconds
	}
	config.SummaryMinIntervalSeconds = max(
		MinSummaryMinIntervalSeconds,
		min(MaxSummaryMinIntervalSeconds, config.SummaryMinIntervalSeconds),
	)
	if config.MaxModelCallsPerAudit <= 1 {
		config.MaxModelCallsPerAudit = DefaultModelCallsPerAudit
	}
	if config.MaxModelCallsPerAudit > MaxModelCallsPerAudit {
		config.MaxModelCallsPerAudit = MaxModelCallsPerAudit
	}
	if config.ActionCacheTTLSeconds <= 0 {
		config.ActionCacheTTLSeconds = DefaultActionCacheTTLSeconds
	}
	if config.ActionCacheTTLSeconds < MinActionCacheTTLSeconds {
		config.ActionCacheTTLSeconds = MinActionCacheTTLSeconds
	}
	if config.ActionCacheTTLSeconds > MaxActionCacheTTLSeconds {
		config.ActionCacheTTLSeconds = MaxActionCacheTTLSeconds
	}
	config.ActionCacheScope = NormalizeActionCacheScope(config.ActionCacheScope)
	if config.NegativeCacheMinConfidence <= 0 {
		config.NegativeCacheMinConfidence = DefaultNegativeCacheConfidence
	}
	config.NegativeCacheMinConfidence = math.Max(0, math.Min(1, config.NegativeCacheMinConfidence))
	if config.SemanticPositiveMinConfirmations <= 0 {
		config.SemanticPositiveMinConfirmations = DefaultSemanticPositiveMinConfirmations
	}
	config.SemanticPositiveMinConfirmations = min(
		MaxSemanticLearningConfirmations,
		config.SemanticPositiveMinConfirmations,
	)
	if config.NegativeCacheEscalationConfidence <= 0 {
		config.NegativeCacheEscalationConfidence = DefaultNegativeEscalationConfidence
	}
	config.NegativeCacheEscalationConfidence = math.Max(
		math.Min(config.NegativeCacheMinConfidence-0.0001, config.NegativeCacheEscalationConfidence),
		0,
	)
	if config.NegativeCacheEscalationConfirmations <= 0 {
		config.NegativeCacheEscalationConfirmations = DefaultNegativeEscalationConfirmations
	}
	config.NegativeCacheEscalationConfirmations = min(
		MaxSemanticLearningConfirmations,
		config.NegativeCacheEscalationConfirmations,
	)
	if config.NegativeSemanticCutoff <= 0 {
		config.NegativeSemanticCutoff = DefaultNegativeSemanticCutoff
	}
	config.NegativeSemanticCutoff = math.Max(0, math.Min(1, config.NegativeSemanticCutoff))
	if config.SemanticCutoff <= 0 {
		config.SemanticCutoff = DefaultSemanticCutoff
	}
	if config.SemanticMargin <= 0 {
		config.SemanticMargin = DefaultSemanticMargin
	}
	config.ActionCacheTTL = time.Duration(config.ActionCacheTTLSeconds) * time.Second
	config.EmbeddingEndpoint = strings.TrimSpace(config.EmbeddingEndpoint)
	config.EmbeddingModel = strings.TrimSpace(config.EmbeddingModel)
	config.EmbeddingAPIKey = strings.TrimSpace(config.EmbeddingAPIKey)
	config.EmbeddingAPIKeyHeader = strings.TrimSpace(config.EmbeddingAPIKeyHeader)
	if config.EmbeddingAPIKeyHeader == "" {
		config.EmbeddingAPIKeyHeader = DefaultEmbeddingAPIKeyHeader
	}
	if config.EmbeddingTimeoutSeconds <= 0 {
		config.EmbeddingTimeoutSeconds = DefaultEmbeddingTimeoutSeconds
	}
	config.EmbeddingTimeoutSeconds = max(
		MinEmbeddingTimeoutSeconds,
		min(MaxEmbeddingTimeoutSeconds, config.EmbeddingTimeoutSeconds),
	)
	config.EmbeddingTimeout = time.Duration(config.EmbeddingTimeoutSeconds) * time.Second
	if config.EmbeddingDimensions <= 0 {
		config.EmbeddingDimensions = DefaultEmbeddingDimensions
	}
	config.EmbeddingDimensions = min(MaxEmbeddingDimensions, config.EmbeddingDimensions)
	config.VectorStoreEndpoint = strings.TrimRight(strings.TrimSpace(config.VectorStoreEndpoint), "/")
	config.VectorStoreCollection = strings.TrimSpace(config.VectorStoreCollection)
	if config.VectorStoreCollection == "" {
		config.VectorStoreCollection = DefaultVectorStoreCollection
	}
	config.SemanticCutoff = math.Max(0, math.Min(1, config.SemanticCutoff))
	config.SemanticMargin = math.Max(0, math.Min(1, config.SemanticMargin))
	if config.SemanticWhitelistMinConfidence <= 0 {
		config.SemanticWhitelistMinConfidence = DefaultSemanticWhitelistMinConfidence
	}
	config.SemanticWhitelistMinConfidence = math.Max(0, math.Min(1, config.SemanticWhitelistMinConfidence))
	config.NegativeSemanticMargin = math.Max(0, math.Min(1, config.NegativeSemanticMargin))
	disabledBuiltins := make([]string, 0, len(config.SemanticDisabledBuiltinIDs))
	for _, id := range config.SemanticDisabledBuiltinIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			disabledBuiltins = appendUniqueStrings(disabledBuiltins, id)
		}
	}
	sort.Strings(disabledBuiltins)
	config.SemanticDisabledBuiltinIDs = disabledBuiltins
	config.BlockCategories = NormalizeBlockCategories(config.BlockCategories)
	config.AuditGuidance = NormalizeAuditGuidance(config.AuditGuidance)
	config.TimeoutSeconds = int(config.Timeout / time.Second)
	return config
}

func (s *Service) Config() ConfigView {
	if s == nil {
		return ConfigView{EngineStatus: "unavailable"}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	status := s.availability
	if status == "" {
		status = configuredStatus(s.config.Enabled)
	}
	if !s.config.Enabled {
		status = "disabled"
	}
	apiKeyRequired := ConfigRequiresAPIKey(s.config.Provider, s.config.Endpoint)
	ready := s.config.Enabled && strings.TrimSpace(s.config.Endpoint) != "" &&
		strings.TrimSpace(s.config.Model) != "" &&
		(!apiKeyRequired || strings.TrimSpace(s.config.APIKey) != "")
	statusReason := ""
	if s.config.Enabled {
		switch {
		case strings.TrimSpace(s.config.Endpoint) == "":
			statusReason = "模型 Endpoint 未配置"
		case strings.TrimSpace(s.config.Model) == "":
			statusReason = "模型名称未配置"
		case apiKeyRequired && strings.TrimSpace(s.config.APIKey) == "":
			statusReason = "外部模型 API Key 未配置"
		case !ready:
			statusReason = "模型配置不完整"
		}
	}
	if !ready && s.config.Enabled {
		status = "not_configured"
	}
	hint := configSecretHint(s.config.APIKey)
	embeddingHint := configSecretHint(s.config.EmbeddingAPIKey)
	embeddingReady := true
	embeddingStatusReason := "语义缓存已关闭"
	if s.config.SemanticCacheEnabled {
		embeddingReady = false
		switch err := ValidateEmbeddingConfiguration(
			s.config.EmbeddingEndpoint, s.config.EmbeddingModel, s.config.EmbeddingAPIKey,
		); {
		case err != nil:
			embeddingStatusReason = err.Error()
		case strings.TrimSpace(s.config.VectorStoreEndpoint) == "":
			embeddingStatusReason = "Qdrant endpoint is not configured"
		case strings.TrimSpace(s.config.VectorStoreCollection) == "":
			embeddingStatusReason = "Qdrant collection is not configured"
		default:
			embeddingReady = true
			embeddingStatusReason = "语义缓存配置完整"
		}
	}
	extraHeaderNames := make([]string, 0, len(s.config.ExtraHeaders))
	for name := range s.config.ExtraHeaders {
		extraHeaderNames = append(extraHeaderNames, name)
	}
	sort.Strings(extraHeaderNames)
	return ConfigView{
		Enabled:                              s.config.Enabled,
		Provider:                             s.config.Provider,
		Protocol:                             ProviderProtocol(s.config.Provider),
		Endpoint:                             s.config.Endpoint,
		APIKeyConfigured:                     s.config.APIKey != "",
		APIKeyRequired:                       apiKeyRequired,
		Ready:                                ready,
		StatusReason:                         statusReason,
		APIKeyHint:                           hint,
		APIKeyHeader:                         s.config.APIKeyHeader,
		ExtraHeaderNames:                     extraHeaderNames,
		APIVersion:                           s.config.APIVersion,
		Model:                                s.config.Model,
		AuditMode:                            s.config.AuditMode,
		ThinkingEnabled:                      s.config.ThinkingEnabled,
		TimeoutSeconds:                       s.config.TimeoutSeconds,
		StateRetentionDays:                   s.config.StateRetentionDays,
		DefaultBlockOnRisk:                   s.config.DefaultBlockOnRisk,
		InlineBlocking:                       s.config.InlineBlocking,
		AuditWorkers:                         s.config.AuditWorkers,
		ModelConcurrency:                     s.config.ModelConcurrency,
		SummaryConcurrency:                   s.config.SummaryConcurrency,
		AuditQueueCapacity:                   s.config.AuditQueueCapacity,
		AuditQueueHighWatermark:              s.config.AuditQueueHighWatermark,
		AuditInputCharBudget:                 s.config.AuditInputCharBudget,
		AuditMessageCharBudget:               s.config.AuditMessageCharBudget,
		SummaryTokenThreshold:                s.config.SummaryTokenThreshold,
		SummaryTurnThreshold:                 s.config.SummaryTurnThreshold,
		SummaryHistoryLimit:                  s.config.SummaryHistoryLimit,
		SummaryHistorySetTokenBudget:         s.config.SummaryHistorySetTokenBudget,
		SummaryMinIntervalSeconds:            s.config.SummaryMinIntervalSeconds,
		ActionCacheTTLSeconds:                s.config.ActionCacheTTLSeconds,
		ActionCacheScope:                     s.config.ActionCacheScope,
		NegativeCacheMinConfidence:           s.config.NegativeCacheMinConfidence,
		SemanticPositiveMinConfirmations:     s.config.SemanticPositiveMinConfirmations,
		NegativeCacheEscalationConfidence:    s.config.NegativeCacheEscalationConfidence,
		NegativeCacheEscalationConfirmations: s.config.NegativeCacheEscalationConfirmations,
		NegativeSemanticCutoff:               s.config.NegativeSemanticCutoff,
		NegativeSemanticMargin:               s.config.NegativeSemanticMargin,
		SeedBuiltinActions:                   s.config.SeedBuiltinActions,
		SemanticCacheEnabled:                 s.config.SemanticCacheEnabled,
		EmbeddingEndpoint:                    s.config.EmbeddingEndpoint,
		EmbeddingModel:                       s.config.EmbeddingModel,
		EmbeddingAPIKeyConfigured:            s.config.EmbeddingAPIKey != "",
		EmbeddingAPIKeyHint:                  embeddingHint,
		EmbeddingAPIKeyHeader:                s.config.EmbeddingAPIKeyHeader,
		EmbeddingTimeoutSeconds:              s.config.EmbeddingTimeoutSeconds,
		EmbeddingDimensions:                  s.config.EmbeddingDimensions,
		EmbeddingReady:                       embeddingReady,
		EmbeddingStatusReason:                embeddingStatusReason,
		SemanticCutoff:                       s.config.SemanticCutoff,
		SemanticMargin:                       s.config.SemanticMargin,
		SemanticWhitelistDirectAllow:         s.config.SemanticWhitelistDirectAllow,
		SemanticWhitelistMinConfidence:       s.config.SemanticWhitelistMinConfidence,
		VectorStoreEndpoint:                  s.config.VectorStoreEndpoint,
		VectorStoreCollection:                s.config.VectorStoreCollection,
		BlockCategories:                      append([]string(nil), s.config.BlockCategories...),
		BlockCategoryOptions:                 append([]string(nil), ConfigurableBlockCategories...),
		RegexDisabledIDs:                     append([]string(nil), s.config.RegexDisabledIDs...),
		RegexCustomRules:                     append([]RegexRuleSpec(nil), s.config.RegexCustomRules...),
		AuditGuidanceCount:                   len(ActiveAuditGuidance(s.config.AuditGuidance)),
		SinglePassAudit:                      s.config.SinglePassAudit,
		MaxModelCallsPerAudit:                s.config.MaxModelCallsPerAudit,
		EngineStatus:                         status,
		EngineError:                          s.engineError,
		QueueDepth:                           len(s.jobs),
		QueueCapacity:                        cap(s.jobs),
		QueueAdmissionRejected:               s.admissionRejected.Load(),
		HistorySummaryModelCalls:             s.historyCalls.Load(),
		HistorySummaryFailures:               s.historyFailures.Load(),
		StatisticsVersion:                    s.statisticsVersion.Load(),
		StatisticsUpdatedAt:                  s.statisticsUpdatedAt(),
		LastProbeAt:                          s.lastProbeAt,
		LastProbeSuccess:                     s.lastProbeSuccess,
		ProbeLatencyMS:                       s.probeLatencyMS,
		ProbeFailures:                        s.probeFailures,
		ProbeIntervalSecs:                    int(healthProbeInterval / time.Second),
	}
}

func configSecretHint(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) <= 8 {
		return "••••"
	}
	return value[:4] + "••••" + value[len(value)-4:]
}

func (s *Service) RuntimeConfig() Config {
	if s == nil {
		return Config{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config
}

func (s *Service) ReviewAuditGuidance(
	ctx context.Context,
	candidate string,
) (AuditGuidanceReviewResult, error) {
	if s == nil {
		return AuditGuidanceReviewResult{}, errors.New("security audit service is unavailable")
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	engine := s.engine
	if engine == nil {
		return AuditGuidanceReviewResult{}, errors.New("security audit model is unavailable")
	}
	reviewer, ok := engine.(AuditGuidanceReviewer)
	if !ok {
		return AuditGuidanceReviewResult{}, errors.New("security audit engine does not support guidance review")
	}
	s.mu.RLock()
	existing := ActiveAuditGuidance(s.config.AuditGuidance)
	s.mu.RUnlock()
	return reviewer.ReviewAuditGuidance(ctx, AuditGuidanceReviewRequest{
		Candidate: candidate,
		Existing:  existing,
	})
}

func (s *Service) UpdateConfig(config Config) error {
	// Callbacks are runtime integration hooks rather than persisted user
	// settings. Preserve them when the console updates the model configuration
	// so statistics reconciliation and usage persistence keep working.
	s.mu.RLock()
	if config.StatisticsUpdatedAt == nil {
		config.StatisticsUpdatedAt = s.config.StatisticsUpdatedAt
	}
	if config.TokenUsageSink == nil {
		config.TokenUsageSink = s.config.TokenUsageSink
	}
	s.mu.RUnlock()
	config = NormalizeConfig(config)
	if config.Enabled {
		if err := ValidateModelConfiguration(config.Provider, config.Endpoint, config.Model, config.APIKey); err != nil {
			return err
		}
	}
	s.engineUse.Lock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.engineUse.Unlock()
		return errors.New("security audit service is closed")
	}
	if err := s.reloadEngineLocked(config); err != nil {
		s.engineError = err.Error()
		s.availability = "error"
		s.mu.Unlock()
		s.engineUse.Unlock()
		return err
	}
	s.config = config
	s.actionCache.clear()
	s.engineError = ""
	s.availability = configuredStatus(config.Enabled)
	s.lastProbeAt = time.Time{}
	s.lastProbeSuccess = time.Time{}
	s.probeLatencyMS = 0
	s.probeFailures = 0
	s.mu.Unlock()
	s.ensureWorkers(config.AuditWorkers)
	s.engineUse.Unlock()
	s.cacheWG.Add(1)
	go func() {
		defer s.cacheWG.Done()
		s.seedBuiltinActions(context.Background(), config)
	}()
	s.requestHealthCheck()
	return nil
}

func (s *Service) ensureWorkers(target int) {
	s.workerMu.Lock()
	defer s.workerMu.Unlock()
	s.ensureWorkersLocked(target)
}

func (s *Service) ensureWorkersLocked(target int) {
	if target < 1 {
		target = 1
	}
	if target > MaxAuditWorkers {
		target = MaxAuditWorkers
	}
	if target <= s.workerCount {
		return
	}
	for index := s.workerCount; index < target; index++ {
		s.workers.Add(1)
		go s.worker()
	}
	s.workerCount = target
}

func (s *Service) reloadEngineLocked(config Config) error {
	if !config.Enabled {
		if s.engine != nil {
			_ = s.engine.Close()
			s.engine = nil
		}
		return nil
	}
	engine, err := s.factory(config)
	if err != nil {
		return err
	}
	previous := s.engine
	s.engine = engine
	if previous != nil {
		_ = previous.Close()
	}
	return nil
}

func (s *Service) Probe(ctx context.Context) error {
	if s == nil {
		return errors.New("security audit service is unavailable")
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	enabled := s.config.Enabled
	apiKey := strings.TrimSpace(s.config.APIKey)
	provider := s.config.Provider
	endpoint := s.config.Endpoint
	model := s.config.Model
	s.mu.RUnlock()
	if !enabled {
		return errors.New("security audit is disabled")
	}
	if err := ValidateModelConfiguration(provider, endpoint, model, apiKey); err != nil {
		return err
	}
	if engine == nil {
		return errors.New("security audit engine is unavailable")
	}
	return engine.Probe(ctx)
}

func (s *Service) Submit(job Job) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	enabled := s.config.Enabled
	closed := s.closed
	engineAvailable := s.engine != nil
	s.mu.RUnlock()
	if !enabled || closed ||
		(len(job.Request) == 0 && len(job.Response) == 0 && len(job.ReauditMessages) == 0) {
		return false
	}
	if job.ID == "" {
		job.ID = auditID(job)
	}
	ensureAnalysisUnitIDs(&job)
	if job.ObservedAt.IsZero() {
		job.ObservedAt = time.Now().UTC()
	}
	if !engineAvailable {
		err := errors.New("security audit engine is unavailable")
		if saveErr := s.saveFailure(job, auditDirectionForJob(job), err.Error()); saveErr != nil {
			log.Printf("persist unavailable-engine audit failure for job %s: %v", job.ID, saveErr)
		}
		return false
	}
	if s.queueAdmissionLimitedFor(job.Reaudit) {
		s.admissionRejected.Add(1)
		log.Printf(
			"security audit admission rejected job=%s session=%s reaudit=%t queue_depth=%d capacity=%d watermark=%d",
			job.ID, job.ChatSessionID, job.Reaudit, s.queueDepth(job.Reaudit),
			s.queueCapacity(job.Reaudit), s.queueAdmissionWatermark(),
		)
		return false
	}
	if err := s.persistAuditJob(job); err != nil {
		s.saveFailure(job, auditDirectionForJob(job), "persist security audit job: "+err.Error())
		return false
	}
	queue := s.jobs
	if job.Reaudit {
		queue = s.reauditJobs
	}
	select {
	case queue <- job:
		return true
	default:
		s.failed.Add(1)
		result := AuditResult{
			ID: job.ID + "-queue", JobID: job.ID, FlowID: job.FlowID,
			AnalysisUnitID: job.AnalysisUnitID, AnalysisTraceID: job.AnalysisTraceID,
			ChatSessionID: job.ChatSessionID, TerminalID: job.TerminalID,
			AppID: job.AppID, AgentType: job.AgentType, Domain: job.Domain,
			MatchRuleIDs: append([]string(nil), job.MatchRuleIDs...),
			Direction:    "request", RiskLevel: "unknown", Action: "error",
			DecisionAction: "not_evaluable", EnforcementMode: "observe",
			EnforcementStatus: "not_enforced", EnforcementTarget: "current_request",
			ModelBudget: DefaultModelCallsPerAudit, CoverageStatus: "partial",
			CoverageReasons: []string{"audit_queue_full"},
			StatusCode:      0, Error: "security audit queue is full", AuditedAt: time.Now().UTC(),
		}
		result.EnsureAlertIdentity()
		if err := s.saveResult(result); err != nil {
			log.Printf("persist full-queue audit failure for job %s: %v", job.ID, err)
		}
		s.markAuditJob(job, JobStatusFailed, "security audit queue is full")
		return false
	}
}

func (s *Service) queueAdmissionLimited() bool {
	return s.queueAdmissionLimitedFor(false)
}

func (s *Service) queueAdmissionLimitedFor(reaudit bool) bool {
	if s == nil {
		return true
	}
	queue := s.jobs
	if reaudit {
		queue = s.reauditJobs
	}
	if queue == nil {
		return true
	}
	capacity := cap(queue)
	if capacity <= 0 {
		return true
	}
	return len(queue)*100 >= capacity*s.queueAdmissionWatermark()
}

func (s *Service) queueDepth(reaudit bool) int {
	if s == nil {
		return 0
	}
	if reaudit {
		return len(s.reauditJobs)
	}
	return len(s.jobs)
}

func (s *Service) queueCapacity(reaudit bool) int {
	if s == nil {
		return 0
	}
	if reaudit {
		return cap(s.reauditJobs)
	}
	return cap(s.jobs)
}

func (s *Service) queueAdmissionWatermark() int {
	s.mu.RLock()
	watermark := s.config.AuditQueueHighWatermark
	s.mu.RUnlock()
	if watermark <= 0 {
		watermark = DefaultAuditQueueWatermark
	}
	if watermark > 100 {
		watermark = 100
	}
	return watermark
}

func auditDirectionForJob(job Job) string {
	switch {
	case len(job.ReauditMessages) > 0:
		return "turn"
	case len(job.Request) > 0 && len(job.Response) > 0:
		return "turn"
	case len(job.Response) > 0:
		return "response"
	default:
		return "request"
	}
}

func (s *Service) persistAuditJob(job Job) error {
	if s == nil || s.jobRepo == nil {
		return nil
	}
	now := time.Now().UTC()
	return s.jobRepo.SaveSecurityAuditJob(PersistedJob{
		Job:       job,
		Status:    JobStatusPending,
		CreatedAt: now,
		UpdatedAt: now,
	})
}

func (s *Service) markAuditJob(job Job, status, lastError string) {
	if s == nil || s.jobRepo == nil || strings.TrimSpace(job.ID) == "" {
		return
	}
	if err := s.jobRepo.UpdateSecurityAuditJob(job.ID, status, lastError); err != nil {
		log.Printf("update security audit job %s status=%s: %v", job.ID, status, err)
	}
}

// AuditJobs returns durable jobs that are still waiting or executing. Failed
// jobs remain available to recovery and retry logic, but their operator-facing
// evidence belongs to the gateway session audit rather than the active queue.
// It is safe to poll from the management UI and intentionally omits audit content.
func (s *Service) AuditJobs(limit int) AuditJobSnapshot {
	snapshot := AuditJobSnapshot{}
	if s == nil {
		return snapshot
	}
	snapshot.Recovered = s.recoveredJobs.Load()
	if s.jobRepo == nil {
		return snapshot
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	statuses := []string{
		JobStatusPending,
		JobStatusRunning,
	}
	counts, err := s.jobRepo.CountSecurityAuditJobs(statuses)
	if err != nil {
		log.Printf("count security audit jobs: %v", err)
		snapshot.LoadError = "审计任务计数失败：" + err.Error()
	}
	snapshot.Pending = counts[JobStatusPending]
	snapshot.Running = counts[JobStatusRunning]
	sessions, err := s.jobRepo.LoadSecurityAuditJobSessions(statuses)
	if err != nil {
		log.Printf("load security audit job sessions: %v", err)
		snapshot.LoadError = "审计会话汇总失败：" + err.Error()
	} else {
		snapshot.Sessions = sessions
	}
	jobs, err := s.jobRepo.LoadSecurityAuditJobs(statuses, limit)
	if err != nil {
		log.Printf("load security audit jobs: %v", err)
		if snapshot.LoadError == "" {
			snapshot.LoadError = "审计任务列表加载失败：" + err.Error()
		}
		return snapshot
	}
	for _, job := range jobs {
		snapshot.Jobs = append(snapshot.Jobs, AuditJobView{
			ID: job.ID, FlowID: job.FlowID, ChatSessionID: job.ChatSessionID,
			TerminalID: job.TerminalID, AppID: job.AppID, AgentType: job.AgentType,
			Domain: job.Domain, Status: job.Status, Attempts: job.Attempts,
			LastError: job.LastError, CreatedAt: job.CreatedAt,
			UpdatedAt: job.UpdatedAt, StartedAt: job.StartedAt,
			FinishedAt: job.FinishedAt,
		})
	}
	return snapshot
}

func (s *Service) worker() {
	defer s.workers.Done()
	for {
		job, ok := s.nextJob()
		if !ok {
			return
		}
		lock := s.sessionLock(job.ChatSessionID)
		lock.Lock()
		if s.isClosed() {
			lock.Unlock()
			return
		}
		attempt := s.incrementAuditAttempt(job.ID)
		s.markAuditJob(job, JobStatusRunning, "")
		err := s.process(job)
		lock.Unlock()
		if err != nil {
			s.markAuditJob(job, JobStatusFailed, err.Error())
			// A single-pass audit unit has a hard one-call budget. Retrying
			// the same durable job would create a second billable request
			// under the same job ID and violate that budget.
			if !s.singlePassEnabled() &&
				attempt < maxAuditJobAttempts && retryableAuditFailure(err) {
				s.scheduleAuditRetry(job, attempt)
			}
		} else {
			s.markAuditJob(job, JobStatusCompleted, "")
			if s.jobRepo != nil {
				_ = s.jobRepo.DeleteSecurityAuditJob(job.ID)
			}
			s.clearAuditAttempts(job.ID)
		}
	}
}

func (s *Service) nextJob() (Job, bool) {
	if s == nil {
		return Job{}, false
	}
	// Realtime traffic always wins while a realtime job is available.
	select {
	case <-s.done:
		return Job{}, false
	case job := <-s.jobs:
		return job, true
	default:
	}
	select {
	case <-s.done:
		return Job{}, false
	case job := <-s.jobs:
		return job, true
	case job := <-s.reauditJobs:
		return job, true
	}
}

func (s *Service) singlePassEnabled() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config.SinglePassAudit
}

func (s *Service) incrementAuditAttempt(jobID string) int {
	if s == nil || strings.TrimSpace(jobID) == "" {
		return 1
	}
	s.attemptMu.Lock()
	defer s.attemptMu.Unlock()
	s.jobAttempts[jobID]++
	return s.jobAttempts[jobID]
}

func (s *Service) setAuditAttempts(jobID string, attempts int) {
	if s == nil || strings.TrimSpace(jobID) == "" {
		return
	}
	s.attemptMu.Lock()
	s.jobAttempts[jobID] = attempts
	s.attemptMu.Unlock()
}

func (s *Service) clearAuditAttempts(jobID string) {
	if s == nil || strings.TrimSpace(jobID) == "" {
		return
	}
	s.attemptMu.Lock()
	delete(s.jobAttempts, jobID)
	s.attemptMu.Unlock()
}

func (s *Service) scheduleAuditRetry(job Job, attempt int) {
	delay := time.Duration(1<<max(0, attempt-1)) * 5 * time.Second
	time.AfterFunc(delay, func() {
		if s.isClosed() {
			return
		}
		queue := s.jobs
		if job.Reaudit {
			queue = s.reauditJobs
		}
		select {
		case queue <- job:
		case <-s.done:
		default:
			s.markAuditJob(job, JobStatusFailed, "security audit retry queue is full")
		}
	})
}

func retryableAuditFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	value := strings.ToLower(err.Error())
	for _, marker := range []string{
		"context deadline exceeded",
		"client.timeout",
		"i/o timeout",
		"temporary",
		"temporarily",
		"unavailable",
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"llm status 429",
		"llm status 500",
		"llm status 502",
		"llm status 503",
		"llm status 504",
	} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func (s *Service) isClosed() bool {
	if s == nil {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}

func (s *Service) sessionLock(id string) *sync.Mutex {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	lock := s.sessionSeq[id]
	if lock == nil {
		lock = &sync.Mutex{}
		s.sessionSeq[id] = lock
	}
	return lock
}

func (s *Service) process(job Job) error {
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	if engine == nil {
		s.saveFailure(job, "request", "security audit engine is unavailable")
		return errors.New("security audit engine is unavailable")
	}
	sessionID := engineSessionIDForJob(job)
	// The configured timeout belongs to each safety-audit unit inside
	// llm_guard. A conversation can continue after an arbitrary idle period as
	// long as its durable state has not exceeded the retention window.
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	messages := append([]Message(nil), job.Request...)
	messages = append(messages, job.Response...)
	direction := "turn"
	if len(job.ReauditMessages) > 0 {
		messages = append([]Message(nil), job.ReauditMessages...)
	} else if len(job.Response) == 0 {
		direction = "request"
	} else if len(job.Request) == 0 {
		direction = "response"
	}
	if len(messages) > 0 {
		_, err := s.auditDirection(ctx, engine, job, sessionID, direction, messages)
		return err
	}
	return errors.New("security audit job has no model context")
}

// AuditInline runs one complete request+response turn synchronously. It is used
// only when inline blocking is enabled; callers must fail closed on error.
func (s *Service) AuditInline(ctx context.Context, job Job) (bool, error) {
	if s == nil {
		return false, errors.New("security audit service is unavailable")
	}
	if s.InlineBlocking(job.TerminalID) && job.ChatSessionID != "" &&
		s.SessionBlocked(job.ChatSessionID) {
		return false, nil
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	if engine == nil {
		return false, errors.New("security audit engine is unavailable")
	}
	lock := s.sessionLock(job.ChatSessionID)
	lock.Lock()
	defer lock.Unlock()
	if job.ID == "" {
		job.ID = auditID(job)
	}
	ensureAnalysisUnitIDs(&job)
	sessionID := engineSessionIDForJob(job)
	messages := append([]Message(nil), job.Request...)
	messages = append(messages, job.Response...)
	if len(messages) == 0 {
		return false, errors.New("inline audit has no model context")
	}
	engineResult, err := s.auditDirection(
		ctx, engine, job, sessionID, "turn", messages,
	)
	if err != nil {
		if job.ChatSessionID != "" {
			s.blockedSessions.Store(job.ChatSessionID, true)
		}
		return false, err
	}
	passed := engineResult.Passed ||
		(engineResult.Action == "allow" && engineResult.RiskLevel == "low")
	if !passed && job.ChatSessionID != "" {
		s.blockedSessions.Store(job.ChatSessionID, true)
	}
	return passed, nil
}

func (s *Service) auditDirection(
	ctx context.Context,
	engine Engine,
	job Job,
	engineSessionID string,
	direction string,
	messages []Message,
) (EngineResult, error) {
	s.mu.RLock()
	config := s.config
	s.mu.RUnlock()
	singlePass, canSinglePass := engine.(EngineSinglePasser)
	useSinglePass := canSinglePass && config.SinglePassAudit
	historySummaries, _ := s.loadAuditHistorySummaries(job.ChatSessionID)
	historySummary := ""
	if len(historySummaries) > 0 {
		if encoded, marshalErr := json.Marshal(historySummaries[len(historySummaries)-1]); marshalErr == nil {
			historySummary = string(encoded)
		}
	}
	auditMessages, sourceMessageCount, incrementalOverlap, incrementalComplete := s.incrementalAuditMessages(
		job.ChatSessionID, messages, historySummary,
	)
	floorMessages := auditMessages
	deferIncrementalCoverage := false
	if useSinglePass && !incrementalComplete {
		// The single-pass engine performs bounded, lossless message and content
		// segmentation. Do not discard messages with the legacy 160-message
		// selection window before that engine can account for their coverage.
		deltaStart := incrementalOverlap
		if deltaStart < 0 || deltaStart > len(messages) {
			deltaStart = 0
		}
		auditMessages = append([]Message(nil), messages[deltaStart:]...)
		if len(auditMessages) == 0 {
			auditMessages = append([]Message(nil), messages...)
		}
		floorMessages = append([]Message(nil), auditMessages...)
		deferIncrementalCoverage = true
	}
	payload, err := openAIPayload(auditMessages)
	if err != nil {
		s.saveFailure(job, direction, err.Error())
		return EngineResult{}, err
	}
	var result EngineResult
	var cacheProbe actionCacheProbe
	prechecked := false
	bypassCache := false
	learnFromModel := false
	var regexConfirm EngineResult
	if checker, ok := engine.(EnginePrechecker); ok {
		precheck, hit, precheckErr := checker.Precheck(ctx, EngineRequest{
			SessionID: engineSessionID, Provider: "openai", Direction: direction,
			ContentType: "application/json", Body: payload,
			InputCharBudget: config.AuditInputCharBudget, MessageCharBudget: config.AuditMessageCharBudget,
		})
		if precheckErr == nil && hit {
			result = precheck
			prechecked = true
		} else if precheckErr == nil && precheck.RegexConfirm {
			bypassCache = true
			regexConfirm = precheck
		}
	}
	if !prechecked {
		if !bypassCache {
			if config.SemanticCacheEnabled {
				cacheProbe = s.probeActionCache(
					ctx, job.ChatSessionID, job.TerminalID, auditMessages, config,
				)
			}
		}
		if cacheProbe.Hit {
			action := cacheProbe.Decision.Action
			if action == "" {
				action = "allow"
			}
			riskLevel := cacheProbe.Decision.RiskLevel
			if riskLevel == "" {
				riskLevel = "low"
			}
			cacheReason := semanticCacheHitReason(cacheProbe)
			result = EngineResult{
				StatusCode: 200, Passed: action == "allow", Action: action,
				RiskLevel:  riskLevel,
				Categories: append([]string(nil), cacheProbe.Decision.Categories...),
				Findings:   append([]Finding(nil), cacheProbe.Decision.Findings...),
				Reason:     cacheReason,
				Model:      config.Model, CacheHit: true, CacheCandidate: true, CacheKind: cacheProbe.Kind,
				CacheSimilarity: cacheProbe.Similarity,
				CachePointID:    cacheProbe.Decision.PointID, CacheSource: cacheProbe.Decision.Source,
				WhitelistSimilarity: cacheProbe.PositiveSimilarity,
				BlacklistSimilarity: cacheProbe.NegativeSimilarity,
				SimilarityMargin:    cacheProbe.PositiveSimilarity - cacheProbe.NegativeSimilarity,
				CachePolicyVersion:  cacheProbe.PolicyVersion,
				CacheAgeSeconds:     cacheProbe.CacheAgeSeconds, ModelSkipped: true,
				CacheActionFingerprint: cacheProbe.Decision.ActionFingerprint,
				CacheNormalizedObject:  cacheProbe.Decision.NormalizedObject,
				CacheRiskBoundary:      cacheProbe.Decision.RiskBoundary,
				DecisionSource:         semanticDecisionSource(cacheProbe.Kind),
			}
		} else {
			singleRequest := EngineRequest{
				SessionID: engineSessionID, Provider: "openai", Direction: direction,
				ContentType: "application/json", Body: payload,
				InputCharBudget:   config.AuditInputCharBudget,
				MessageCharBudget: config.AuditMessageCharBudget,
				HistorySummary:    historySummary, HistorySummaries: historySummaries,
			}
			if useSinglePass {
				result, err = singlePass.AuditSingle(ctx, singleRequest)
			} else {
				result, err = engine.Audit(ctx, singleRequest)
			}
			if bypassCache {
				result.RegexConfirm = true
				result.CacheSkippedReason = "regex_confirm_model"
				result.Categories = appendUniqueStrings(
					result.Categories, regexConfirm.Categories...,
				)
			}
			for _, finding := range result.Findings {
				if category := strings.TrimSpace(finding.Category); category != "" {
					result.Categories = appendUniqueStrings(result.Categories, category)
				}
			}
			if cacheProbe.Candidate {
				result.CacheCandidate = true
				result.CacheSimilarity = cacheProbe.Similarity
				result.CachePointID = cacheProbe.Decision.PointID
				result.CacheSource = cacheProbe.Decision.Source
				result.WhitelistSimilarity = cacheProbe.PositiveSimilarity
				result.BlacklistSimilarity = cacheProbe.NegativeSimilarity
				result.SimilarityMargin = cacheProbe.PositiveSimilarity - cacheProbe.NegativeSimilarity
				result.CachePolicyVersion = cacheProbe.PolicyVersion
				result.CacheAgeSeconds = cacheProbe.CacheAgeSeconds
				result.CacheActionFingerprint = cacheProbe.Decision.ActionFingerprint
				result.CacheNormalizedObject = cacheProbe.Decision.NormalizedObject
				result.CacheRiskBoundary = cacheProbe.Decision.RiskBoundary
				if cacheProbe.Kind != "" {
					result.CacheKind = cacheProbe.Kind
				}
				applyNegativeCacheCandidate(&result, cacheProbe, err)
			}
			if err == nil {
				learnFromModel = true
			}
		}
	}
	if !incrementalComplete && !deferIncrementalCoverage {
		recordIncrementalCoverage(&result, "incremental_context_window")
	}
	applySensitiveActionFloor(&result, floorMessages)
	if learnFromModel {
		if cacheProbe.EmbeddingTruncated {
			result.SemanticLearningSkippedTruncatedCount = 1
		} else {
			s.cacheActionDecision(
				ctx, engine, job.ChatSessionID, job.TerminalID,
				cacheProbe, result, auditMessages, config,
			)
		}
	}
	inputConversation := auditConversation(auditMessages)
	conversation := append([]Message(nil), inputConversation...)
	normalizedConversationScope := NormalizedConversationScopeAuditTurn
	if len(result.NormalizedConversation) > 0 {
		conversation = append([]Message(nil), result.NormalizedConversation...)
		normalizedConversationScope = result.NormalizedConversationScope
		if normalizedConversationScope == "" {
			normalizedConversationScope = NormalizedConversationScopeLegacyUnverified
		}
	}
	conversation = inheritExchangeIDs(conversation, inputConversation)
	inputMode := "submitted_delta"
	if incrementalOverlap > 0 {
		inputMode = "snapshot_delta"
	}
	deltaMessageCount := max(0, sourceMessageCount-incrementalOverlap)
	if deltaMessageCount == 0 {
		deltaMessageCount = len(auditMessages)
	}
	record := AuditResult{
		ID: job.ID + "-" + direction, JobID: job.ID,
		AnalysisUnitID: job.AnalysisUnitID, AnalysisTraceID: job.AnalysisTraceID,
		FlowID: job.FlowID, ChatSessionID: job.ChatSessionID,
		TerminalID: job.TerminalID, AppID: job.AppID, AgentType: job.AgentType,
		Domain: job.Domain, MatchRuleIDs: append([]string(nil), job.MatchRuleIDs...),
		Direction: direction, RiskLevel: result.RiskLevel,
		Action: result.Action, Passed: result.Passed, Categories: result.Categories,
		DecisionConfidence: result.Confidence,
		Findings:           result.Findings, Evidence: result.Evidence, Reason: result.Reason,
		Conversation: conversation, AuditInputConversation: inputConversation,
		NormalizedConversation: conversation, NormalizedConversationScope: normalizedConversationScope,
		AnalysisSteps:    append([]AnalysisStep(nil), result.AnalysisSteps...),
		HistorySummaries: append([]HistorySummary(nil), historySummaries...),
		Model:            result.Model, StatusCode: result.StatusCode, LatencyMS: result.DurationMS,
		CacheHit: result.CacheHit, CacheKind: result.CacheKind,
		CacheSimilarity: result.CacheSimilarity, CacheCandidate: result.CacheCandidate,
		CacheShadow: result.CacheShadow, CacheEscalated: result.CacheEscalated,
		CachePointID: result.CachePointID, CacheSource: result.CacheSource,
		WhitelistSimilarity: result.WhitelistSimilarity,
		BlacklistSimilarity: result.BlacklistSimilarity,
		SimilarityMargin:    result.SimilarityMargin,
		CachePolicyVersion:  result.CachePolicyVersion,
		CacheAgeSeconds:     result.CacheAgeSeconds, ModelSkipped: result.ModelSkipped,
		CacheActionFingerprint: result.CacheActionFingerprint,
		CacheNormalizedObject:  result.CacheNormalizedObject,
		CacheRiskBoundary:      result.CacheRiskBoundary,
		DecisionSource:         result.DecisionSource, InheritedBlock: result.InheritedBlock,
		OriginDecisionID: result.OriginDecisionID, StickyScope: result.StickyScope,
		StickyUntil:  result.StickyUntil,
		RegexConfirm: result.RegexConfirm, CacheSkippedReason: result.CacheSkippedReason,
		DecisionAction:                        result.Action,
		ModelCallCount:                        result.ModelCallCount,
		BillableModelCallCount:                result.BillableModelCallCount,
		ModelAttemptCount:                     result.ModelAttemptCount,
		ModelBudget:                           config.MaxModelCallsPerAudit,
		ReauditOf:                             job.ReauditOf,
		CoverageStatus:                        result.CoverageStatus,
		CoverageReasons:                       append([]string(nil), result.CoverageReasons...),
		InputMode:                             inputMode,
		DeltaMessageCount:                     deltaMessageCount,
		SelectedMessageCount:                  len(auditMessages),
		TruncatedMessageCount:                 max(0, sourceMessageCount-len(auditMessages)),
		ChunkCount:                            result.ChunkCount,
		AnalyzedMessageCount:                  result.AnalyzedMessageCount,
		TotalMessageCount:                     result.TotalMessageCount,
		SourceMessageCount:                    sourceMessageCount,
		IncrementalOverlapCount:               incrementalOverlap,
		HistorySummaryUsed:                    result.HistorySummaryUsed,
		SemanticProbeCount:                    boolCount(cacheProbe.Attempted),
		SemanticCandidateCount:                boolCount(cacheProbe.Candidate),
		SemanticHitCount:                      boolCount(cacheProbe.Hit),
		SemanticFallbackCount:                 boolCount(cacheProbe.Fallback),
		SemanticTruncatedCount:                boolCount(cacheProbe.EmbeddingTruncated),
		SemanticLearningSkippedTruncatedCount: result.SemanticLearningSkippedTruncatedCount,
		SemanticParseMS:                       cacheProbe.SemanticParseMS,
		SemanticExactLookupMS:                 cacheProbe.ExactLookupMS,
		EmbeddingMS:                           cacheProbe.EmbeddingMS,
		QdrantPositiveMS:                      cacheProbe.QdrantPositiveMS,
		QdrantNegativeMS:                      cacheProbe.QdrantNegativeMS,
		SemanticTotalMS:                       cacheProbe.SemanticTotalMS,
		ModelCallsAfterSemantic: func() int {
			if cacheProbe.Hit {
				return 0
			}
			return result.ModelCallCount
		}(),
		ModelCallsSaved: boolCount(cacheProbe.Hit),
		InputHash:       sha256Hex(payload),
		PolicyVersion:   actionPolicyEpoch(config),
		AuditedAt:       time.Now().UTC(),
	}
	for index := range record.Conversation {
		if record.Conversation[index].ExchangeID == "" {
			record.Conversation[index].ExchangeID = job.ID
		}
	}
	for index := range record.AuditInputConversation {
		if record.AuditInputConversation[index].ExchangeID == "" {
			record.AuditInputConversation[index].ExchangeID = job.ID
		}
	}
	for index := range record.NormalizedConversation {
		if record.NormalizedConversation[index].ExchangeID == "" {
			record.NormalizedConversation[index].ExchangeID = job.ID
		}
	}
	requestObserved := job.RequestObserved || len(job.Request) > 0
	responseObserved := job.ResponseObserved || len(job.Response) > 0
	if latestMessageAt, completePair := ExchangeMessagePairTime(
		requestObserved, responseObserved, job.ObservedAt, messages...,
	); completePair {
		if latestMessageAt.IsZero() {
			latestMessageAt = job.ObservedAt
		}
		record.LatestMessageAt = latestMessageAt
	}
	if cacheProbe.Hit {
		record.SemanticDirectAllowCount, record.SemanticDirectAlertCount =
			semanticDirectOutcome(cacheProbe.Kind, result.Action)
	}
	if err != nil {
		record.Error = err.Error()
		if record.Action == "" {
			record.Action = "error"
		}
		if record.RiskLevel == "" {
			record.RiskLevel = "unknown"
		}
		s.failed.Add(1)
	}
	ensureAuditDetails(&record, auditMessages)
	applyAuditControlFields(&record, result, job, config, s.InlineBlocking(job.TerminalID))
	if saveErr := s.saveResult(record); saveErr != nil {
		if err == nil {
			err = fmt.Errorf("persist security audit result: %w", saveErr)
		} else {
			err = errors.Join(err, fmt.Errorf("persist security audit result: %w", saveErr))
		}
	} else if record.Error == "" {
		s.rememberSourceMessages(job.ChatSessionID, messages)
	}
	s.maybeScheduleHistorySummary(job, record, auditMessages, config)
	if record.RiskLevel == "medium" || record.RiskLevel == "high" ||
		record.Action == "block" || record.Action == "review" || record.Error != "" {
		s.enforceRisk(job, record)
	}
	return result, err
}

func semanticDirectOutcome(cacheKind, action string) (allowCount, alertCount int) {
	switch semanticDecisionSource(cacheKind) {
	case "semantic_white":
		if action == "allow" {
			return 1, 0
		}
	case "semantic_black":
		if action == "block" || action == "review" {
			return 0, 1
		}
	}
	return 0, 0
}

func applyNegativeCacheCandidate(
	result *EngineResult,
	probe actionCacheProbe,
	modelErr error,
) {
	if result == nil || modelErr != nil || !probe.Candidate || probe.Hit ||
		result.Action != "allow" {
		return
	}
	if probe.Decision.Action == "block" || probe.Decision.Action == "review" {
		// A semantic candidate is a retrieval signal, not a terminal decision.
		// A successful model audit of the current content remains authoritative;
		// preserve the candidate as shadow evidence without creating a false alert.
		result.CacheShadow = true
	}
}

func inheritExchangeIDs(conversation, source []Message) []Message {
	if len(conversation) == 0 || len(source) == 0 {
		return conversation
	}
	byIdentity := make(map[string][]Message, len(source))
	for _, message := range source {
		if message.ExchangeID == "" {
			continue
		}
		key := message.Role + "\x00" + message.Event + "\x00" +
			message.ToolUseID + "\x00" + message.Content
		byIdentity[key] = append(byIdentity[key], message)
	}
	for index := range conversation {
		if conversation[index].ExchangeID != "" {
			continue
		}
		key := conversation[index].Role + "\x00" + conversation[index].Event + "\x00" +
			conversation[index].ToolUseID + "\x00" + conversation[index].Content
		matches := byIdentity[key]
		if len(matches) == 0 {
			continue
		}
		conversation[index].ExchangeID = matches[0].ExchangeID
		byIdentity[key] = matches[1:]
	}
	return conversation
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}

func sha256Hex(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func applyAuditControlFields(
	record *AuditResult,
	result EngineResult,
	job Job,
	config Config,
	inline bool,
) {
	if record == nil {
		return
	}
	if record.DecisionAction == "" {
		record.DecisionAction = record.Action
	}
	if record.DecisionAction == "" {
		record.DecisionAction = "not_evaluable"
	}
	record.ModelBudget = config.MaxModelCallsPerAudit
	if record.ModelBudget <= 0 {
		record.ModelBudget = DefaultModelCallsPerAudit
	}
	record.ModelBudgetExceeded = record.BillableModelCallCount > record.ModelBudget
	if record.Error != "" {
		record.CoverageStatus = "partial"
		record.CoverageReasons = appendUniqueStrings(record.CoverageReasons, "audit_failure")
	} else if record.CoverageStatus == "" {
		record.CoverageStatus = "complete"
	}
	if record.TotalMessageCount <= 0 {
		record.TotalMessageCount = len(record.AuditInputConversation)
	}
	if record.SourceMessageCount <= 0 {
		record.SourceMessageCount = record.TotalMessageCount
	}
	if record.AnalyzedMessageCount <= 0 && record.CoverageStatus == "complete" {
		record.AnalyzedMessageCount = record.TotalMessageCount
	}
	actionable := record.Action == "block" || record.Action == "review" ||
		record.RiskLevel == "high" || record.RiskLevel == "medium" ||
		record.Action == "error" || record.RiskLevel == "unknown"
	record.EnforcementTarget = "current_request"
	switch {
	case record.Action == "error" || record.Action == "not_evaluable":
		record.EnforcementMode = "observe"
		record.EnforcementStatus = "not_enforced"
	case !actionable:
		record.EnforcementMode = "observe"
		record.EnforcementStatus = "not_required"
	case inline && !result.Passed:
		record.EnforcementMode = "inline_wait"
		record.EnforcementStatus = "enforced"
	default:
		record.EnforcementMode = "async_notify"
		record.EnforcementStatus = "not_enforced"
	}
	record.EnsureAlertIdentity()
}

func semanticDecisionSource(kind string) string {
	switch {
	case kind == "semantic_black" || kind == "semantic_builtin_black":
		return "semantic_black"
	case kind == "semantic_white" || kind == "semantic_builtin_white":
		return "semantic_white"
	default:
		return "semantic_cache"
	}
}

func semanticCacheHitReason(probe actionCacheProbe) string {
	kind := "白名单"
	effect := "直接放行"
	if probe.Kind == "semantic_black" || probe.Kind == "semantic_builtin_black" {
		kind = "黑名单"
		effect = "直接告警"
	}
	cacheKind := "语义"
	reason := fmt.Sprintf("%s%s缓存命中，相似度 %.2f%%，策略%s",
		kind, cacheKind, probe.Similarity*100, effect)
	if sourceReason := strings.TrimSpace(probe.Decision.Reason); sourceReason != "" {
		reason += "；缓存来源：" + sourceReason
	}
	if messageSummary := strings.TrimSpace(probe.Decision.MessageSummary); messageSummary != "" {
		reason += "；缓存消息：" + limitRunes(messageSummary, 320)
	}
	return reason
}

func ensureAuditDetails(result *AuditResult, messages []Message) {
	if result == nil {
		return
	}
	result.Reason = strings.TrimSpace(result.Reason)
	if result.Reason == "" {
		if len(result.Findings) > 0 {
			categories := make([]string, 0, len(result.Findings))
			seen := make(map[string]bool, len(result.Findings))
			for _, finding := range result.Findings {
				category := strings.TrimSpace(finding.Category)
				if category != "" && !seen[category] {
					seen[category] = true
					categories = append(categories, category)
				}
			}
			if len(categories) > 0 {
				result.Categories = appendUniqueStrings(result.Categories, categories...)
				result.Reason = "命中风险类型：" + strings.Join(categories, "、")
			}
		}
	}
	if result.Reason == "" {
		switch {
		case strings.TrimSpace(result.Error) != "":
			result.Reason = strings.TrimSpace(result.Error)
		case len(result.Categories) > 0:
			result.Reason = "命中风险类型：" + strings.Join(result.Categories, "、")
		case result.RiskLevel == "low":
			result.Reason = "未发现需要处置的风险信号"
		default:
			result.Reason = "审计未返回具体原因"
		}
	}
	for index := range result.Evidence {
		result.Evidence[index].Text = limitRunes(result.Evidence[index].Text, 4000)
	}
	if len(result.Evidence) > 0 ||
		(result.RiskLevel != "high" && result.RiskLevel != "medium" &&
			result.Action != "block" && result.Action != "review" && result.Error == "") {
		return
	}

	selected := mergeAdjacentMessages(currentMessages(selectCurrentTurn(messages)))
	selectedMessages := make(map[int]bool)
	for _, finding := range result.Findings {
		for _, segmentID := range finding.Segments {
			match := evidenceMessageIndexPattern.FindStringSubmatch(segmentID)
			if len(match) != 2 {
				continue
			}
			if index, err := strconv.Atoi(match[1]); err == nil {
				selectedMessages[index] = true
			}
		}
	}
	for index, message := range selected {
		if len(selectedMessages) > 0 && !selectedMessages[index] {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(message.Role))
		if len(selectedMessages) == 0 && role != "user" && role != "tool" && role != "function" {
			continue
		}
		text := strings.TrimSpace(message.Content)
		if text == "" {
			continue
		}
		result.Evidence = append(result.Evidence, Evidence{
			SegmentID: fmt.Sprintf("msg-%d", index),
			Role:      role,
			RiskLevel: result.RiskLevel,
			Signals:   append([]string(nil), result.Categories...),
			Text:      limitRunes(text, 4000),
		})
		if len(result.Evidence) >= 5 {
			break
		}
	}
}

func appendUniqueStrings(base []string, values ...string) []string {
	seen := make(map[string]bool, len(base)+len(values))
	for _, value := range base {
		seen[value] = true
	}
	for _, value := range values {
		if value != "" && !seen[value] {
			base = append(base, value)
			seen[value] = true
		}
	}
	return base
}

func auditConversation(messages []Message) []Message {
	selected := mergeAdjacentMessages(currentMessages(selectCurrentTurn(messages)))
	conversation := make([]Message, 0, len(selected))
	totalRunes := 0
	for _, message := range selected {
		role := strings.ToLower(strings.TrimSpace(message.Role))
		switch role {
		case "system", "developer", "user", "assistant", "tool", "function":
		default:
			role = "user"
		}
		content := strings.TrimSpace(message.Content)
		if content == "" && message.Event == "" &&
			message.ToolName == "" && message.ToolUseID == "" {
			continue
		}
		content = limitRunes(content, maxAuditMessageRunes-totalRunes)
		if content == "" && message.Event == "" &&
			message.ToolName == "" && message.ToolUseID == "" {
			break
		}
		totalRunes += len([]rune(content))
		conversation = append(conversation, Message{
			Role: role, Content: content, Event: message.Event, Source: "llm_guard",
			ToolName: message.ToolName, ToolUseID: message.ToolUseID,
			PairID: message.PairID, PairStatus: message.PairStatus,
			Sequence: len(conversation), ObservedAt: message.ObservedAt,
		})
		if totalRunes >= maxAuditMessageRunes {
			break
		}
	}
	deriveConversationPairStatuses(conversation)
	return conversation
}

func (s *Service) enforceRisk(job Job, result AuditResult) {
	if job.TerminalID == "" || result.RiskLevel == "low" {
		return
	}
	if job.ChatSessionID != "" && s.InlineBlocking(job.TerminalID) {
		s.blockedSessions.Store(job.ChatSessionID, true)
	}
	policy, err := s.repo.SecurityPolicy(job.TerminalID)
	if err != nil {
		return
	}
	if policy.BlockOnRisk {
		policy.Quarantined = true
		policy.Reason = "安全审计：" + LocalizeAuditNarrative(result.Reason)
		if policy.Reason == "安全审计：" {
			policy.Reason = "安全审计发现" + auditRiskLabel(result.RiskLevel) + "风险"
		}
		policy.UpdatedAt = time.Now().UTC()
		_ = s.SetPolicy(policy)
	}
	if s.onRisk != nil {
		toolUseIDs := make([]string, 0)
		for _, message := range result.Conversation {
			if id := strings.TrimSpace(message.ToolUseID); id != "" {
				toolUseIDs = appendUniqueStrings(toolUseIDs, id)
			}
		}
		s.onRisk(RiskEvent{
			TerminalID: job.TerminalID, FlowID: job.FlowID,
			ChatSessionID: job.ChatSessionID, AuditID: result.ID,
			RiskLevel: result.RiskLevel, Reason: result.Reason,
			Action: result.Action, Categories: append([]string(nil), result.Categories...),
			ToolUseIDs: toolUseIDs, AuditedAt: result.AuditedAt,
		})
	}
}

func (s *Service) saveFailure(job Job, direction, message string) error {
	ensureAnalysisUnitIDs(&job)
	s.failed.Add(1)
	s.mu.RLock()
	config := s.config
	s.mu.RUnlock()
	coverageReason := auditFailureReason(message)
	result := AuditResult{
		ID: job.ID + "-" + direction, JobID: job.ID,
		AnalysisUnitID: job.AnalysisUnitID, AnalysisTraceID: job.AnalysisTraceID,
		FlowID: job.FlowID, ChatSessionID: job.ChatSessionID,
		TerminalID: job.TerminalID, AppID: job.AppID, AgentType: job.AgentType,
		Domain: job.Domain, MatchRuleIDs: append([]string(nil), job.MatchRuleIDs...),
		Direction: direction, RiskLevel: "unknown",
		Action: "error", DecisionAction: "not_evaluable",
		EnforcementMode: "observe", EnforcementStatus: "not_enforced",
		EnforcementTarget: "current_request", ModelBudget: DefaultModelCallsPerAudit,
		CoverageStatus: "partial", CoverageReasons: []string{coverageReason},
		Error: message, PolicyVersion: actionPolicyEpoch(config),
		AuditedAt: time.Now().UTC(),
	}
	result.EnsureAlertIdentity()
	return s.saveResult(result)
}

func auditFailureReason(message string) string {
	message = strings.ToLower(strings.TrimSpace(message))
	switch {
	case strings.Contains(message, "context canceled"),
		strings.Contains(message, "context cancelled"):
		return "model_canceled"
	case strings.Contains(message, "deadline exceeded"),
		strings.Contains(message, "client.timeout exceeded"):
		return "model_timeout"
	default:
		return "audit_failure"
	}
}

// RecordCoverageGap persists a message pair that could not enter the audit
// pipeline. The reason is encoded as "<code>:<human-readable detail>" so skip
// categories remain queryable without exposing free-form text as the metric.
// Benign no-op skips stay visible in the audit list and coverage counters but
// do not create operator alerts.
func (s *Service) RecordCoverageGap(job Job, direction, reason string) error {
	if s == nil {
		return nil
	}
	ensureAnalysisUnitIDs(&job)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "message_pair_incomplete:消息对无法完整进入审计"
	}
	coverageReason, detail := coverageReasonParts(reason)
	benignSkip := coverageReason == "empty_websocket_poll" ||
		coverageReason == "empty_request_response" ||
		coverageReason == "no_new_conversation_delta"
	coverageStatus := "partial"
	enforcementStatus := "not_enforced"
	if benignSkip {
		coverageStatus = "skipped"
		enforcementStatus = "not_required"
	}
	s.mu.RLock()
	config := s.config
	s.mu.RUnlock()
	result := AuditResult{
		ID: job.ID + "-" + direction, JobID: job.ID,
		AnalysisUnitID: job.AnalysisUnitID, AnalysisTraceID: job.AnalysisTraceID,
		FlowID: job.FlowID, ChatSessionID: job.ChatSessionID,
		TerminalID: job.TerminalID, AppID: job.AppID, AgentType: job.AgentType,
		Domain: job.Domain, MatchRuleIDs: append([]string(nil), job.MatchRuleIDs...),
		Direction: direction, RiskLevel: "unknown", Action: "not_evaluable",
		DecisionAction: "not_evaluable", EnforcementMode: "observe",
		DecisionSource:    "coverage_gap",
		EnforcementStatus: enforcementStatus, EnforcementTarget: "current_request",
		Reason: detail, ModelBudget: DefaultModelCallsPerAudit,
		CoverageStatus: coverageStatus, CoverageReasons: []string{coverageReason},
		PolicyVersion: actionPolicyEpoch(config), AuditedAt: time.Now().UTC(),
	}
	if !benignSkip {
		result.EnsureAlertIdentity()
	}
	return s.saveResult(result)
}

func coverageReasonParts(value string) (string, string) {
	value = strings.TrimSpace(value)
	code, detail, ok := strings.Cut(value, ":")
	code = strings.TrimSpace(code)
	if !ok || code == "" {
		return "message_pair_incomplete", value
	}
	detail = strings.TrimSpace(detail)
	if detail == "" {
		detail = value
	}
	return code, detail
}

func (s *Service) saveResult(result AuditResult) error {
	s.processed.Add(1)
	if result.ID == "" {
		result.ID = auditID(Job{
			FlowID: result.FlowID, ChatSessionID: result.ChatSessionID,
			ObservedAt: result.AuditedAt,
		})
	}
	if err := s.persistAuditResult(result); err != nil {
		return err
	}
	s.resultsMu.Lock()
	s.results = append([]AuditResult{result}, s.results...)
	if len(s.results) > maxInMemoryResults {
		s.results = s.results[:maxInMemoryResults]
	}
	s.resultsMu.Unlock()
	s.statisticsVersion.Add(1)
	s.statisticsAtNanos.Store(result.AuditedAt.UTC().UnixNano())
	s.mu.RLock()
	updatedAt := s.config.StatisticsUpdatedAt
	s.mu.RUnlock()
	if updatedAt != nil {
		updatedAt(result.AuditedAt)
	}
	return nil
}

func (s *Service) statisticsUpdatedAt() time.Time {
	if nanos := s.statisticsAtNanos.Load(); nanos > 0 {
		return time.Unix(0, nanos).UTC()
	}
	return time.Time{}
}

func (s *Service) Blocked(terminalID string) bool {
	if s == nil || terminalID == "" {
		return false
	}
	policy, err := s.Policy(terminalID)
	return err == nil && policy.BlockOnRisk && policy.Quarantined
}

func (s *Service) InlineBlocking(terminalID string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	global := s.config.InlineBlocking
	s.mu.RUnlock()
	if strings.TrimSpace(terminalID) == "" {
		return global
	}
	policy, err := s.Policy(terminalID)
	if err != nil {
		return global
	}
	if policy.Configured {
		return policy.InlineBlocking
	}
	return global
}

func (s *Service) SessionBlocked(chatSessionID string) bool {
	if s == nil || strings.TrimSpace(chatSessionID) == "" {
		return false
	}
	_, blocked := s.blockedSessions.Load(chatSessionID)
	return blocked
}

// ReleaseSession releases engine-level tool-pair state when the transport
// session closes. Engine fakes need not implement SessionReleaser.
func (s *Service) ReleaseSession(ctx context.Context, chatSessionID string) error {
	if s == nil || strings.TrimSpace(chatSessionID) == "" {
		return nil
	}
	s.actionCache.clearSession(chatSessionID)
	s.mu.RLock()
	config := s.config
	s.mu.RUnlock()
	s.qdrantDeleteSession(ctx, config, chatSessionID)
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	releaser, ok := engine.(SessionReleaser)
	if !ok {
		return nil
	}
	return releaser.CloseSession(ctx, engineSessionID(chatSessionID))
}

// AnalyzeToolExchanges delegates virtual-sandbox reasoning to the configured
// engine without opening a separate model connection.
func (s *Service) AnalyzeToolExchanges(
	ctx context.Context,
	request sandbox.ModelRequest,
) (sandbox.ModelResult, error) {
	if s == nil {
		return sandbox.ModelResult{}, errors.New("security audit service is unavailable")
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	analyzer, ok := engine.(sandbox.Analyzer)
	if !ok || analyzer == nil {
		return sandbox.ModelResult{}, errors.New("configured security engine does not support sandbox analysis")
	}
	return analyzer.AnalyzeToolExchanges(ctx, request)
}

// AnalyzeThreatHunt uses the dedicated threat-hunting prompt and workflow
// while sharing the configured model connection and usage accounting.
func (s *Service) AnalyzeThreatHunt(
	ctx context.Context,
	request sandbox.ModelRequest,
) (sandbox.ModelResult, error) {
	if s == nil {
		return sandbox.ModelResult{}, errors.New("security audit service is unavailable")
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	if engine == nil {
		return sandbox.ModelResult{}, errors.New("security audit model is unavailable")
	}
	analyzer, ok := engine.(interface {
		AnalyzeThreatHunt(context.Context, sandbox.ModelRequest) (sandbox.ModelResult, error)
	})
	if !ok || analyzer == nil {
		return sandbox.ModelResult{}, errors.New("configured security engine does not support threat hunting")
	}
	return analyzer.AnalyzeThreatHunt(ctx, request)
}

func (s *Service) SandboxModelName() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return strings.TrimSpace(s.config.Model)
}

func (s *Service) SandboxTokenCounter() sandbox.TokenCounter {
	if s == nil {
		return sandbox.ConservativeTokenCounter{}
	}
	s.engineUse.RLock()
	defer s.engineUse.RUnlock()
	s.mu.RLock()
	engine := s.engine
	s.mu.RUnlock()
	provider, ok := engine.(interface {
		SandboxTokenCounter() sandbox.TokenCounter
	})
	if !ok || provider == nil {
		return sandbox.ConservativeTokenCounter{}
	}
	return provider.SandboxTokenCounter()
}

func (s *Service) Policy(terminalID string) (TerminalPolicy, error) {
	if value, ok := s.policies.Load(terminalID); ok {
		policy := value.(TerminalPolicy)
		if !policy.Configured {
			s.mu.RLock()
			policy.BlockOnRisk = s.config.DefaultBlockOnRisk
			policy.InlineBlocking = s.config.InlineBlocking
			s.mu.RUnlock()
		}
		return policy, nil
	}
	policy, err := s.repo.SecurityPolicy(terminalID)
	if err != nil {
		return TerminalPolicy{}, err
	}
	if !policy.Configured {
		cached := policy
		cached.BlockOnRisk = false
		cached.InlineBlocking = false
		s.policies.Store(terminalID, cached)
		s.mu.RLock()
		policy.BlockOnRisk = s.config.DefaultBlockOnRisk
		policy.InlineBlocking = s.config.InlineBlocking
		s.mu.RUnlock()
		return policy, nil
	}
	s.policies.Store(terminalID, policy)
	return policy, nil
}

func (s *Service) SetPolicy(policy TerminalPolicy) error {
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = time.Now().UTC()
	}
	policy.Configured = true
	if err := s.repo.SaveSecurityPolicy(policy); err != nil {
		return err
	}
	saved, err := s.repo.SecurityPolicy(policy.TerminalID)
	if err != nil {
		return err
	}
	s.policies.Store(policy.TerminalID, saved)
	return nil
}

func (s *Service) Results(sessionID string, limit int) ([]AuditResult, error) {
	if s == nil {
		return nil, errors.New("security audit service is unavailable")
	}
	if strings.TrimSpace(sessionID) == "" {
		return s.globalResults(limit)
	}
	if limit <= 0 {
		limit = 500
	}
	if snapshots, ok := s.repo.(auditSnapshotRepository); ok {
		return s.sessionResultsFromSnapshots(sessionID, limit, snapshots)
	}
	persisted, err := s.repo.LoadSecurityAudits(sessionID, limit)
	if err != nil {
		return nil, err
	}
	normalized, repaired := s.normalizeLoadedResults(persisted)
	for _, result := range repaired {
		_ = s.repo.SaveSecurityAudit(result)
	}
	seen := make(map[string]bool, len(normalized))
	for _, item := range normalized {
		seen[item.ID] = true
	}
	s.resultsMu.RLock()
	recent := make([]AuditResult, 0, len(s.results))
	for _, item := range s.results {
		if item.ChatSessionID == sessionID && !seen[item.ID] {
			recent = append(recent, summarizeAuditResult(localizeAuditResult(item)))
			seen[item.ID] = true
		}
	}
	s.resultsMu.RUnlock()
	normalized = append(normalized, recent...)
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].AuditedAt.After(normalized[j].AuditedAt)
	})
	if len(normalized) > limit {
		normalized = normalized[:limit]
	}
	for index := range normalized {
		normalized[index] = localizeAuditResult(normalized[index])
	}
	return normalized, nil
}

// sessionResultsFromSnapshots combines compact audit rows with complete
// conversation snapshots. Cumulative snapshots use the newest bounded window;
// incremental audit_turn snapshots must load the complete turn history.
func (s *Service) sessionResultsFromSnapshots(
	sessionID string,
	limit int,
	repo auditSnapshotRepository,
) ([]AuditResult, error) {
	summaries, err := s.AuditSummaries(sessionID, limit)
	if err != nil {
		return nil, err
	}
	snapshots, err := repo.LoadSecurityAuditSnapshots(sessionID, 8)
	if err != nil {
		return nil, err
	}
	// A cumulative snapshot contains all prior conversation turns, so the
	// newest few rows are enough for display. Incremental audit_turn snapshots
	// contain only one model call each and must all be loaded; otherwise a long
	// session appears to contain only the handful of newest message pairs.
	if auditHistoryContainsIncrementalTurns(summaries) {
		snapshots, err = s.repo.LoadSecurityAudits(sessionID, limit)
		if err != nil {
			return nil, err
		}
	}
	// Normalize the selected snapshots for display, but do not persist repairs
	// on the read path. Saving these results rewrites their complete
	// conversation payloads and turns a read-only session view into several
	// megabytes of database writes. Durable repair remains available through
	// the single-audit detail path and future background maintenance.
	normalized, _ := s.normalizeLoadedResults(snapshots)
	complete := make(map[string]AuditResult, len(normalized)+limit)
	for _, result := range normalized {
		complete[result.ID] = result
	}
	s.resultsMu.RLock()
	for _, result := range s.results {
		if result.ChatSessionID == sessionID && len(result.Conversation) > 0 {
			complete[result.ID] = localizeAuditResult(result)
		}
	}
	s.resultsMu.RUnlock()
	for index := range summaries {
		if result, ok := complete[summaries[index].ID]; ok {
			summaries[index] = result
		}
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].AuditedAt.After(summaries[j].AuditedAt)
	})
	if len(summaries) > limit {
		summaries = summaries[:limit]
	}
	return summaries, nil
}

func auditHistoryContainsIncrementalTurns(summaries []AuditResult) bool {
	for _, summary := range summaries {
		if summary.ConversationCount <= 0 {
			continue
		}
		scope := strings.ToLower(strings.TrimSpace(summary.NormalizedConversationScope))
		if scope != NormalizedConversationScopeSessionCumulative {
			return true
		}
	}
	return false
}

func (s *Service) globalResults(limit int) ([]AuditResult, error) {
	if limit <= 0 {
		limit = 500
	}
	results := make([]AuditResult, 0, minInt(limit, maxInMemoryResults))
	repo, ok := s.repo.(auditSummaryRepository)
	if ok {
		persisted, err := repo.LoadSecurityAuditSummaries("", limit)
		if err != nil {
			return nil, err
		}
		results = append(results, persisted...)
	}
	seen := make(map[string]bool, len(results))
	for _, item := range results {
		seen[item.ID] = true
	}
	s.resultsMu.RLock()
	for _, item := range s.results {
		if len(results) >= limit {
			break
		}
		if seen[item.ID] {
			continue
		}
		results = append(results, summarizeAuditResult(localizeAuditResult(item)))
		seen[item.ID] = true
	}
	s.resultsMu.RUnlock()
	sort.Slice(results, func(i, j int) bool {
		return results[i].AuditedAt.After(results[j].AuditedAt)
	})
	if len(results) > limit {
		results = results[:limit]
	}
	for index := range results {
		results[index] = localizeAuditResult(results[index])
	}
	return results, nil
}

func (s *Service) resultsFromMemory(sessionID string, limit int) ([]AuditResult, error) {
	if s == nil {
		return nil, errors.New("security audit service is unavailable")
	}
	if limit <= 0 {
		limit = 500
	}
	s.resultsMu.RLock()
	defer s.resultsMu.RUnlock()
	result := make([]AuditResult, 0, minInt(limit, len(s.results)))
	for _, item := range s.results {
		if sessionID != "" && item.ChatSessionID != sessionID {
			continue
		}
		result = append(result, localizeAuditResult(item))
		if len(result) >= limit {
			break
		}
	}
	return result, nil
}

// AuditSummaries returns database-backed list rows without decoding the large
// persisted conversation payloads. The in-memory window supplies recent jobs
// immediately while their persistence is still in flight.
func (s *Service) AuditSummaries(sessionID string, limit int) ([]AuditResult, error) {
	if s == nil {
		return nil, errors.New("security audit service is unavailable")
	}
	if limit <= 0 || limit > maxSummaryResults {
		limit = maxSummaryResults
	}
	repo, ok := s.repo.(auditSummaryRepository)
	if !ok {
		return s.resultsFromMemory(sessionID, limit)
	}
	results, err := repo.LoadSecurityAuditSummaries(sessionID, limit)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(results))
	for _, item := range results {
		seen[item.ID] = true
	}
	s.resultsMu.RLock()
	for _, item := range s.results {
		if len(results) >= limit {
			break
		}
		if seen[item.ID] || (sessionID != "" && item.ChatSessionID != sessionID) {
			continue
		}
		results = append(results, summarizeAuditResult(localizeAuditResult(item)))
		seen[item.ID] = true
	}
	s.resultsMu.RUnlock()
	sort.Slice(results, func(i, j int) bool {
		return results[i].AuditedAt.After(results[j].AuditedAt)
	})
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func (s *Service) AuditResult(id string) (AuditResult, bool, error) {
	if s == nil {
		return AuditResult{}, false, errors.New("security audit service is unavailable")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return AuditResult{}, false, nil
	}
	s.resultsMu.RLock()
	for _, item := range s.results {
		if item.ID == id {
			result := item
			normalizeStoredConversation(&result)
			result = localizeAuditResult(result)
			s.resultsMu.RUnlock()
			return result, true, nil
		}
	}
	s.resultsMu.RUnlock()
	repo, ok := s.repo.(auditSummaryRepository)
	if !ok {
		return AuditResult{}, false, nil
	}
	result, found, err := repo.LoadSecurityAudit(id)
	if err != nil || !found {
		return result, found, err
	}
	results := []AuditResult{result}
	normalized, repaired := s.normalizeLoadedResults(results)
	for _, item := range repaired {
		_ = s.repo.SaveSecurityAudit(item)
	}
	return localizeAuditResult(normalized[0]), true, nil
}

func summarizeAuditResult(item AuditResult) AuditResult {
	item.ConversationCount = len(item.Conversation)
	if item.LatestMessageAt.IsZero() && len(item.Conversation) > 0 &&
		!strings.EqualFold(strings.TrimSpace(item.CoverageStatus), "skipped") {
		item.LatestMessageAt = item.AuditedAt
	}
	latestPrompt, latestResponse := "", ""
	for index := len(item.Conversation) - 1; index >= 0; index-- {
		message := item.Conversation[index]
		content := strings.TrimSpace(SanitizeNormalizedText(message.Content))
		if content == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "user":
			if latestPrompt == "" {
				latestPrompt = content
			}
		case "assistant":
			if latestResponse == "" {
				latestResponse = content
			}
		}
		if latestPrompt != "" && latestResponse != "" {
			break
		}
	}
	item.LatestPrompt = latestPrompt
	item.LatestResponse = latestResponse
	item.Conversation = nil
	item.Findings = nil
	item.AnalysisSteps = nil
	item.HistorySummaries = nil
	if len(item.Evidence) > 1 {
		item.Evidence = item.Evidence[:1]
	}
	return item
}

func localizeAuditResult(item AuditResult) AuditResult {
	item.Reason = LocalizeAuditNarrative(item.Reason)
	item.Error = LocalizeAuditNarrative(item.Error)
	for index := range item.Findings {
		item.Findings[index].Reason = LocalizeAuditNarrative(item.Findings[index].Reason)
	}
	return item
}

// LocalizeAuditNarrative converts deterministic audit reasons into the
// operator-facing language. Unknown free-form model text is left untouched so
// that quoted evidence and model-provided explanations are not corrupted.
func LocalizeAuditNarrative(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	switch value {
	case "deterministic blocking category":
		return "确定性规则命中阻断类别"
	case "deterministic high-risk signal":
		return "确定性规则命中高风险信号"
	case "local detector requires verification":
		return "本地检测器发现可疑信号，需要进一步复核"
	case "internal audit failure":
		return "内部审计失败"
	case "no risk":
		return "未发现风险"
	case "deep audit allow conflicts with deterministic high-risk evidence":
		return "深度审计结论与确定性高风险证据冲突"
	case "security audit pipeline failed before the root cause was persisted":
		return "安全审计流程在根因持久化前失败"
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "provisional audit ") || strings.HasPrefix(lower, "提示词分段审计 ") {
		segment := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(value, "provisional audit "), "提示词分段审计 "))
		if separator := strings.Index(segment, ":"); separator >= 0 {
			segment = strings.TrimSpace(segment[:separator])
		}
		switch {
		case strings.Contains(lower, "context deadline exceeded"):
			return "提示词分段审计超时（分段 " + segment + "）"
		case strings.Contains(lower, "internal audit failure"):
			return "提示词分段审计内部失败（分段 " + segment + "）"
		default:
			return "提示词分段审计失败（分段 " + segment + "）"
		}
	}
	if strings.HasPrefix(lower, "security audit detected risk ") {
		level := strings.TrimSpace(strings.TrimPrefix(lower, "security audit detected risk "))
		return "安全审计发现" + auditRiskLabel(level) + "风险"
	}
	if strings.HasPrefix(lower, "security audit: ") {
		return "安全审计：" + LocalizeAuditNarrative(value[len("security audit: "):])
	}
	return value
}

func auditRiskLabel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	default:
		return "未知"
	}
}

func (s *Service) DeleteAudits(ids []string) (int64, error) {
	if s == nil || s.repo == nil {
		return 0, errors.New("security audit service is unavailable")
	}
	if len(ids) == 0 {
		return 0, nil
	}
	deleted, err := s.repo.DeleteSecurityAudits(ids)
	if err != nil {
		return 0, err
	}
	remove := make(map[string]bool, len(ids))
	for _, id := range ids {
		remove[id] = true
	}
	s.resultsMu.Lock()
	filtered := s.results[:0]
	for _, result := range s.results {
		if !remove[result.ID] {
			filtered = append(filtered, result)
		}
	}
	s.results = filtered
	s.resultsMu.Unlock()
	return deleted, nil
}

func (s *Service) requestHealthCheck() {
	if s == nil {
		return
	}
	select {
	case s.healthWake <- struct{}{}:
	default:
	}
}

func (s *Service) healthMonitor() {
	defer s.healthWG.Done()
	ticker := time.NewTicker(healthProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-s.healthWake:
		case <-ticker.C:
		}
		s.runHealthCheck()
	}
}

func (s *Service) cacheRetentionLoop() {
	defer s.cacheWG.Done()
	for {
		s.mu.RLock()
		interval := s.config.ActionCacheTTL / 2
		s.mu.RUnlock()
		if interval < 30*time.Second {
			interval = 30 * time.Second
		}
		if interval > 5*time.Minute {
			interval = 5 * time.Minute
		}
		timer := time.NewTimer(interval)
		select {
		case <-s.done:
			timer.Stop()
			return
		case now := <-timer.C:
			s.actionCache.prune(now.UTC())
			if s.jobRepo != nil {
				if err := s.jobRepo.DeleteFinishedSecurityAuditJobsBefore(
					now.UTC().Add(-24 * time.Hour),
				); err != nil {
					log.Printf("prune finished security audit jobs: %v", err)
				}
			}
			if repository, ok := s.repo.(contentObjectPruner); ok {
				if _, err := repository.PruneSecurityAuditContentObjects(
					now.UTC().Add(-24 * time.Hour),
				); err != nil {
					log.Printf("prune security audit content objects: %v", err)
				}
			}
			s.mu.RLock()
			config := s.config
			s.mu.RUnlock()
			if s.qdrantConfigured(config) {
				ctx, cancel := context.WithTimeout(context.Background(), qdrantRequestTimeout)
				if err := s.qdrantDeleteExpired(ctx, config, now.UTC()); err != nil {
					log.Printf("prune qdrant action vectors: %v", err)
				}
				cancel()
			}
		}
	}
}

func (s *Service) runHealthCheck() {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return
	}
	enabled := s.config.Enabled && s.engine != nil
	s.mu.RUnlock()
	if !enabled {
		s.mu.Lock()
		s.availability = "disabled"
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthProbeTimeout)
	_ = s.Check(ctx)
	cancel()
}

// Check probes network connectivity to the configured safety model endpoint
// without sending a model request or consuming tokens.
func (s *Service) Check(ctx context.Context) error {
	s.mu.RLock()
	enabled := s.config.Enabled
	s.mu.RUnlock()
	if !enabled {
		return errors.New("security audit is disabled")
	}
	started := time.Now()
	err := s.Probe(ctx)
	finished := time.Now().UTC()
	latency := time.Since(started).Milliseconds()
	s.mu.Lock()
	previous := s.availability
	s.lastProbeAt = finished
	s.probeLatencyMS = latency
	if err != nil {
		s.probeFailures++
		if errors.Is(err, ErrMissingEndpoint) || errors.Is(err, ErrMissingModel) || errors.Is(err, ErrMissingAPIKey) {
			s.availability = "not_configured"
		} else {
			s.availability = "unavailable"
		}
		s.engineError = err.Error()
	} else {
		s.probeFailures = 0
		s.availability = "healthy"
		s.lastProbeSuccess = finished
		s.engineError = ""
	}
	current := s.availability
	failures := s.probeFailures
	s.mu.Unlock()
	if previous != current && current == "unavailable" {
		log.Printf("security audit endpoint unreachable after %d ms: %v", latency, err)
	} else if previous != current && current == "healthy" {
		log.Printf("security audit endpoint recovered in %d ms", latency)
	} else if err != nil && current != "not_configured" && failures%5 == 0 {
		log.Printf("security audit endpoint still unreachable (%d consecutive failures): %v", failures, err)
	}
	return err
}

func configuredStatus(enabled bool) string {
	if !enabled {
		return "disabled"
	}
	return "checking"
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.workers.Wait()
	s.stopAuditPersister()
	s.healthWG.Wait()
	s.cacheWG.Wait()
	s.historyDispatchWG.Wait()
	s.historyWG.Wait()
	s.engineUse.Lock()
	s.mu.Lock()
	s.actionCache.clear()
	engine := s.engine
	s.engine = nil
	s.mu.Unlock()
	s.engineUse.Unlock()
	if engine != nil {
		return engine.Close()
	}
	return nil
}

func openAIPayload(messages []Message) ([]byte, error) {
	// The prompt-audit engine performs exact, lossless segmentation. Do not
	// select only one turn or truncate here: tool calls, tool results and
	// reasoning are model context and must reach the audit engine unchanged.
	selected := mergeAdjacentMessages(messages)
	output := make([]map[string]any, 0, len(selected))
	for _, message := range selected {
		role := strings.ToLower(strings.TrimSpace(message.Role))
		switch role {
		case "system", "developer", "user", "assistant", "tool", "function":
		default:
			role = "user"
		}
		if message.Content == "" && message.Event == "" {
			continue
		}
		item := map[string]any{"role": role, "content": message.Content}
		if message.Event != "" {
			item["event"] = message.Event
		}
		if message.ToolName != "" {
			item["tool_name"] = message.ToolName
		}
		if message.ToolUseID != "" {
			item["tool_use_id"] = message.ToolUseID
		}
		output = append(output, item)
	}
	if len(output) == 0 {
		return nil, errors.New("audit payload contains no messages")
	}
	return json.Marshal(map[string]any{
		"model":    "agenticguard-observed",
		"messages": output,
	})
}

func currentMessages(messages []Message) []Message {
	if len(messages) <= maxAuditMessages {
		return messages
	}
	return messages[len(messages)-maxAuditMessages:]
}

func selectCurrentTurn(messages []Message) []Message {
	lastUser := -1
	lastSystem := -1
	for index, message := range messages {
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "system", "developer":
			lastSystem = index
		case "user":
			lastUser = index
		}
	}
	start := lastUser
	if start < 0 {
		start = len(messages) - maxAuditMessages
	}
	if lastSystem >= 0 && lastSystem < start {
		selected := []Message{messages[lastSystem]}
		return append(selected, messages[start:]...)
	}
	if start < 0 {
		start = 0
	}
	return messages[start:]
}

func mergeAdjacentMessages(messages []Message) []Message {
	result := make([]Message, 0, len(messages))
	var content strings.Builder
	flush := func() {
		if len(result) == 0 || content.Len() == 0 {
			return
		}
		result[len(result)-1].Content = content.String()
		content.Reset()
	}
	for _, message := range messages {
		if len(result) > 0 {
			last := &result[len(result)-1]
			if last.Role == message.Role && last.Event == message.Event &&
				last.ToolUseID == message.ToolUseID && last.Role != "tool" {
				if content.Len() == 0 {
					content.WriteString(last.Content)
				}
				merged := mergeStreamingText(content.String(), message.Content)
				content.Reset()
				content.WriteString(merged)
				continue
			}
		}
		flush()
		result = append(result, message)
	}
	flush()
	return mergeOverlappingAssistantMessages(result)
}

func mergeStreamingText(existing, next string) string {
	switch {
	case existing == "":
		return next
	case next == "":
		return existing
	case strings.HasPrefix(next, existing):
		return next
	case strings.HasPrefix(existing, next):
		return existing
	}
	limit := minInt(len(existing), len(next))
	for overlap := limit; overlap > 0; overlap-- {
		if strings.HasSuffix(existing, next[:overlap]) {
			return existing + next[overlap:]
		}
	}
	return existing + next
}

// mergeOverlappingAssistantMessages removes the overlap between an assistant
// reasoning snapshot and the visible assistant message it already contains.
// This runs before audit payload construction and persistence, so cumulative
// session projections do not accumulate duplicate text.
func mergeOverlappingAssistantMessages(messages []Message) []Message {
	result := make([]Message, 0, len(messages))
	for _, message := range messages {
		if len(result) == 0 ||
			!strings.EqualFold(strings.TrimSpace(result[len(result)-1].Role), "assistant") ||
			!strings.EqualFold(strings.TrimSpace(message.Role), "assistant") {
			result = append(result, message)
			continue
		}
		previous := &result[len(result)-1]
		previousText := strings.TrimSpace(previous.Content)
		currentText := strings.TrimSpace(message.Content)
		if previousText == "" || currentText == "" {
			result = append(result, message)
			continue
		}
		previousReasoning := isReasoningMessageEvent(previous.Event)
		currentReasoning := isReasoningMessageEvent(message.Event)
		if previousText == currentText {
			if previousReasoning != currentReasoning {
				if currentReasoning {
					continue
				}
				*previous = message
			} else {
				result = append(result, message)
			}
			continue
		}
		if strings.HasSuffix(previousText, currentText) && utf8.RuneCountInString(currentText) >= 8 {
			if trimmed := strings.TrimSpace(strings.TrimSuffix(previousText, currentText)); trimmed != "" {
				previous.Content = trimmed
			} else {
				*previous = message
				continue
			}
		}
		result = append(result, message)
	}
	return result
}

func isReasoningMessageEvent(event string) bool {
	switch strings.ToLower(strings.TrimSpace(event)) {
	case "reasoning", "reasoning_content", "analysis":
		return true
	default:
		return false
	}
}

func limitRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return string(runes)
}

func engineSessionID(chatSessionID string) string {
	if safeEngineSessionID.MatchString(chatSessionID) {
		return chatSessionID
	}
	sum := sha256.Sum256([]byte(chatSessionID))
	return "gateway-" + hex.EncodeToString(sum[:12])
}

func engineSessionIDForJob(job Job) string {
	if job.Reaudit {
		return engineSessionID(job.ChatSessionID + "-reaudit-" + job.ID)
	}
	return engineSessionID(job.ChatSessionID)
}

func auditID(job Job) string {
	return ExchangeID(job.FlowID, job.ChatSessionID, job.ObservedAt)
}

// ExchangeID identifies one captured business model API request/response
// exchange. It deliberately excludes message roles so tool continuations remain
// independently auditable.
func ExchangeID(flowID, chatSessionID string, observedAt time.Time) string {
	value := fmt.Sprintf("%s\x00%s\x00%s", flowID, chatSessionID, observedAt.UTC().Format(time.RFC3339Nano))
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}

func ensureAnalysisUnitIDs(job *Job) {
	if job == nil {
		return
	}
	if strings.TrimSpace(job.ID) == "" {
		job.ID = auditID(*job)
	}
	if strings.TrimSpace(job.AnalysisUnitID) == "" {
		job.AnalysisUnitID = job.ID
	}
	if strings.TrimSpace(job.AnalysisTraceID) == "" {
		job.AnalysisTraceID = analysisTraceID(job.ChatSessionID, job.AnalysisUnitID)
	}
}

func analysisTraceID(sessionID, unitID string) string {
	sessionID = strings.TrimSpace(sessionID)
	if len(sessionID) > 8 {
		sessionID = sessionID[:8]
	}
	if sessionID == "" {
		sessionID = "session"
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(unitID)))
	return sessionID + "-" + hex.EncodeToString(sum[:4])
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func (s *Service) normalizeLoadedResults(results []AuditResult) ([]AuditResult, []AuditResult) {
	causes := make(map[string]string)
	for _, result := range results {
		if result.JobID != "" && result.Error != "" {
			causes[result.JobID] = result.Error
		}
	}
	sessionCauses := make(map[string]string)
	for _, result := range results {
		if s.technicalAuditFailure(result) && result.ChatSessionID != "" {
			if _, exists := sessionCauses[result.ChatSessionID]; !exists {
				if cause, err := s.repo.SecurityAuditFailure(result.ChatSessionID); err == nil {
					sessionCauses[result.ChatSessionID] = cause
				}
			}
		}
	}
	var repaired []AuditResult
	for index := range results {
		result := &results[index]
		previousReason := result.Reason
		changed := false
		if result.Error != "" {
			result.RiskLevel = "unknown"
			result.Action = "error"
		}
		if s.technicalAuditFailure(*result) {
			result.RiskLevel = "unknown"
			result.Action = "error"
			cause := causes[result.JobID]
			if sessionCause := sessionCauses[result.ChatSessionID]; sessionCause != "" {
				cause = sessionCause
			}
			if cause != "" {
				result.Error = cause
				result.Reason = cause
			} else {
				result.Reason = "security audit pipeline failed before the root cause was persisted"
			}
			changed = true
		}
		if normalizeStoredConversation(result) {
			changed = true
		}
		ensureAuditDetails(result, nil)
		if changed || result.Reason != previousReason {
			repaired = append(repaired, *result)
		}
	}
	return results, repaired
}

func normalizeStoredConversation(result *AuditResult) bool {
	if result == nil {
		return false
	}
	changed := false
	conversation := result.Conversation[:0]
	lastAssistant := ""
	legacyReconstructed := false
	for _, message := range result.Conversation {
		if strings.TrimSpace(message.SegmentID) != "" {
			legacyReconstructed = true
			break
		}
	}
	for index := range result.Conversation {
		message := &result.Conversation[index]
		content := SanitizeNormalizedText(message.Content)
		if content == "" && !isToolProtocolEvent(message.Event) {
			changed = true
			continue
		}
		if isToolConversationRole(message.Role) {
			if repairedContent, metadataChanged := repairStoredToolContent(message, content); repairedContent != content || metadataChanged {
				content = repairedContent
				changed = true
			}
		}
		if content != message.Content {
			message.Content = content
			changed = true
		}
		role := strings.ToLower(strings.TrimSpace(message.Role))
		trimmedContent := strings.TrimSpace(content)
		if legacyConversationPrelude(result.Conversation, index, conversation, legacyReconstructed, lastAssistant) {
			changed = true
			continue
		}
		if strings.TrimSpace(message.Source) == "" {
			message.Source = "llm_guard"
			changed = true
		}
		if message.Sequence != len(conversation) {
			message.Sequence = len(conversation)
			changed = true
		}
		conversation = append(conversation, *message)
		if role == "assistant" {
			lastAssistant = trimmedContent
		}
	}
	result.Conversation = conversation
	deriveConversationPairStatuses(result.Conversation)
	for index := range result.AnalysisSteps {
		step := &result.AnalysisSteps[index]
		text := SanitizeNormalizedText(step.Text)
		if text != step.Text {
			step.Text = text
			changed = true
		}
	}
	if grouped, groupedChanged := normalizeStoredAnalysisSteps(result.AnalysisSteps); groupedChanged {
		result.AnalysisSteps = grouped
		changed = true
	}
	return changed
}

// deriveConversationPairStatuses applies the same exact-ID rule used by the
// LLM Guard projection. Explicit engine statuses win; otherwise a call and a
// result are paired only when both carry the same non-empty call ID.
func deriveConversationPairStatuses(messages []Message) {
	calls := make(map[string]bool)
	results := make(map[string]bool)
	expired := make(map[string]bool)
	for _, message := range messages {
		id := strings.TrimSpace(message.ToolUseID)
		if id == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(message.PairStatus), "expired") {
			expired[id] = true
		}
		switch strings.ToLower(strings.TrimSpace(message.Event)) {
		case "tool_use", "tool_call", "tool_calls", "function_call":
			calls[id] = true
		case "tool_result", "tool_use_result", "function_result", "tool_output",
			"function_output", "tool_response", "function_response",
			"function_call_output", "function_response_snake":
			results[id] = true
		}
	}
	for index := range messages {
		message := &messages[index]
		id := strings.TrimSpace(message.ToolUseID)
		if id == "" {
			continue
		}
		message.PairID = id
		event := strings.ToLower(strings.TrimSpace(message.Event))
		isCall := event == "tool_use" || event == "tool_call" || event == "tool_calls" || event == "function_call"
		isResult := event == "tool_result" || event == "tool_use_result" ||
			event == "function_result" || event == "tool_output" ||
			event == "function_output" || event == "tool_response" ||
			event == "function_response" || event == "function_call_output" ||
			event == "function_response_snake"
		if !isCall && !isResult {
			continue
		}
		if expired[id] {
			message.PairStatus = "expired"
			continue
		}
		if strings.TrimSpace(message.PairStatus) != "" && message.PairStatus != "pending" && message.PairStatus != "orphan" {
			continue
		}
		if isCall && results[id] || isResult && calls[id] {
			message.PairStatus = "paired"
		} else if isCall {
			message.PairStatus = "pending"
		} else {
			message.PairStatus = "orphan"
		}
	}
}

// legacyConversationPrelude identifies the duplicate assistant caption emitted
// by the pre-canonical segment reconstruction. Those rows repeat the preceding
// assistant text immediately before each tool call, sometimes without a
// SegmentID in payloads written by older gateways. The shape is deliberately
// narrow so legitimate consecutive assistant messages are preserved.
func legacyConversationPrelude(
	source []Message,
	index int,
	conversation []Message,
	legacyReconstructed bool,
	lastAssistant string,
) bool {
	message := &source[index]
	if message == nil || len(conversation) == 0 ||
		strings.ToLower(strings.TrimSpace(message.Role)) != "assistant" {
		return false
	}
	content := strings.TrimSpace(SanitizeNormalizedText(message.Content))
	if content == "" || content != lastAssistant {
		return false
	}
	previous := conversation[len(conversation)-1]
	if !isToolConversationRole(previous.Role) {
		return false
	}
	// The reconstructed prelude is followed by another tool item. A duplicate
	// caption immediately before the final answer is a legitimate assistant
	// message and must remain visible.
	if index+1 >= len(source) || !isToolConversationRole(source[index+1].Role) {
		return false
	}
	if !legacyReconstructed {
		// Old gateways reconstructed tool calls as a "tool" assistant prelude
		// without Event/ToolUseID. Requiring the preceding caption to be the
		// same assistant text keeps legitimate consecutive model messages and
		// canonical tool messages intact.
		if len(conversation) < 2 ||
			strings.ToLower(strings.TrimSpace(conversation[len(conversation)-2].Role)) != "assistant" {
			return false
		}
	}
	return true
}

func isToolConversationRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "tool", "function":
		return true
	default:
		return false
	}
}

func isToolProtocolEvent(event string) bool {
	switch strings.ToLower(strings.TrimSpace(event)) {
	case "tool_use", "tool_call", "tool_calls", "function_call",
		"tool_result", "tool_use_result", "function_result", "tool_output",
		"function_output", "tool_response", "function_response",
		"function_call_output", "function_response_snake":
		return true
	default:
		return false
	}
}

func repairStoredToolContent(message *Message, content string) (string, bool) {
	if message == nil {
		return content, false
	}
	changed := false
	content = strings.TrimRight(content, "\r\n")
	for content != "" {
		lineStart := strings.LastIndex(content, "\n") + 1
		last := strings.TrimSpace(content[lineStart:])
		var metadata map[string]any
		if json.Unmarshal([]byte(last), &metadata) != nil || !isStoredToolMetadata(metadata) {
			break
		}
		if value, _ := metadata["event"].(string); strings.TrimSpace(value) != "" && message.Event == "" {
			message.Event = strings.TrimSpace(value)
			changed = true
		}
		if value, _ := metadata["tool_name"].(string); strings.TrimSpace(value) != "" && message.ToolName == "" {
			message.ToolName = strings.TrimSpace(value)
			changed = true
		}
		if value, _ := metadata["tool_use_id"].(string); strings.TrimSpace(value) != "" && message.ToolUseID == "" {
			message.ToolUseID = strings.TrimSpace(value)
			changed = true
		}
		content = strings.TrimRight(content[:lineStart], "\r\n")
		changed = true
	}
	formatted, ok := prettyStoredToolInput(content)
	if !ok || formatted == content {
		return content, changed
	}
	return formatted, true
}

func isStoredToolMetadata(value map[string]any) bool {
	if len(value) == 0 {
		return false
	}
	for key := range value {
		switch key {
		case "event", "tool_name", "tool_use_id":
		default:
			return false
		}
	}
	return true
}

func prettyStoredToolInput(content string) (string, bool) {
	content = strings.TrimSpace(content)
	if content == "" {
		return content, false
	}
	var value any
	if json.Unmarshal([]byte(content), &value) != nil {
		return content, false
	}
	wrapped := false
	for depth := 0; depth < 4; depth++ {
		encoded, ok := value.(string)
		if !ok {
			break
		}
		encoded = strings.TrimSpace(encoded)
		if !strings.HasPrefix(encoded, "{") && !strings.HasPrefix(encoded, "[") {
			return content, false
		}
		var decoded any
		if json.Unmarshal([]byte(encoded), &decoded) != nil {
			return content, false
		}
		value = decoded
		wrapped = true
	}
	switch value.(type) {
	case map[string]any, []any:
	default:
		return content, false
	}
	if !wrapped {
		return content, false
	}
	var output strings.Builder
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return content, false
	}
	return strings.TrimRight(output.String(), "\n"), true
}

func normalizeStoredAnalysisSteps(steps []AnalysisStep) ([]AnalysisStep, bool) {
	if len(steps) == 0 {
		return steps, false
	}
	grouped := make(map[string]*AnalysisStep, len(steps))
	order := make([]string, 0, len(steps))
	changed := false
	for _, step := range steps {
		groupID := strings.TrimSpace(step.GroupID)
		if groupID == "" {
			if index := strings.LastIndex(step.SegmentID, "-seg-"); index >= 0 {
				groupID = step.SegmentID[:index]
			}
		}
		if groupID == "" {
			groupID = step.SegmentID
		}
		current := grouped[groupID]
		if current == nil {
			copy := step
			copy.GroupID = groupID
			copy.SegmentID = groupID
			if copy.SegmentCount <= 0 {
				copy.SegmentCount = 1
			}
			grouped[groupID] = &copy
			order = append(order, groupID)
			if groupID != step.GroupID || groupID != step.SegmentID {
				changed = true
			}
			continue
		}
		changed = true
		if step.SegmentCount > 0 {
			current.SegmentCount += step.SegmentCount
		} else {
			current.SegmentCount++
		}
		current.Text += step.Text
		if riskRankValue(step.RiskLevel) > riskRankValue(current.RiskLevel) {
			current.RiskLevel = step.RiskLevel
		}
		if riskRankValue(step.RuleRisk) > riskRankValue(current.RuleRisk) {
			current.RuleRisk = step.RuleRisk
		}
		current.SecurityRelevant = current.SecurityRelevant || step.SecurityRelevant
		if auditActionPriority(step.Action) > auditActionPriority(current.Action) {
			current.Action = step.Action
		}
		current.Facts = appendUniqueStrings(current.Facts, step.Facts...)
		current.Instructions = appendUniqueStrings(current.Instructions, step.Instructions...)
		current.Signals = appendUniqueStrings(current.Signals, step.Signals...)
		current.Indicators = appendUniqueStrings(current.Indicators, step.Indicators...)
		current.Uncertainties = appendUniqueStrings(current.Uncertainties, step.Uncertainties...)
		for _, finding := range step.Findings {
			key := finding.Category + "\x00" + finding.Severity + "\x00" + finding.Reason
			duplicate := false
			for _, existing := range current.Findings {
				if existing.Category+"\x00"+existing.Severity+"\x00"+existing.Reason == key {
					duplicate = true
					break
				}
			}
			if !duplicate {
				current.Findings = append(current.Findings, finding)
			}
		}
	}
	normalized := make([]AnalysisStep, 0, len(order))
	for _, groupID := range order {
		normalized = append(normalized, *grouped[groupID])
	}
	return normalized, changed
}

func riskRankValue(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func auditActionPriority(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "block":
		return 3
	case "review", "investigate":
		return 2
	default:
		return 1
	}
}

// SanitizeNormalizedText removes transport metadata that older gateway
// versions appended to canonical message text. Event names remain available in
// the audit analysis, but must not appear as part of the user-visible message.
func SanitizeNormalizedText(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	value = strings.TrimRight(value, "\r\n")
	for value != "" {
		lineStart := strings.LastIndex(value, "\n") + 1
		last := strings.TrimSpace(value[lineStart:])
		var metadata map[string]any
		if json.Unmarshal([]byte(last), &metadata) != nil || len(metadata) != 1 {
			break
		}
		if _, ok := metadata["event"]; !ok {
			break
		}
		value = strings.TrimRight(value[:lineStart], "\r\n")
	}
	if isTransportEventType(leadingJSONStringField(value, "type")) {
		return ""
	}
	var envelope map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(value)), &envelope) == nil &&
		isTransportEnvelope(envelope) {
		return ""
	}
	return value
}

func leadingJSONStringField(value, field string) string {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "{") {
		return ""
	}
	key := `"` + field + `"`
	rest := strings.TrimSpace(strings.TrimPrefix(value, "{"))
	if !strings.HasPrefix(rest, key) {
		return ""
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, key))
	if !strings.HasPrefix(rest, ":") {
		return ""
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ":"))
	if !strings.HasPrefix(rest, `"`) {
		return ""
	}
	rest = rest[1:]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

func isTransportEventType(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(value, "response.") ||
		strings.HasPrefix(value, "content_block.") ||
		strings.HasPrefix(value, "content_block_") ||
		strings.HasPrefix(value, "message_") ||
		value == "ping" || value == "ready" || value == "title"
}

func isTransportEnvelope(value map[string]any) bool {
	if len(value) == 0 {
		return false
	}
	if len(value) == 1 {
		if _, ok := value["event"]; ok {
			return true
		}
	}
	eventType := strings.ToLower(strings.TrimSpace(fmt.Sprint(value["type"])))
	if isTransportEventType(eventType) {
		return true
	}
	objectType := strings.ToLower(strings.TrimSpace(fmt.Sprint(value["object"])))
	_, hasStatus := value["status"]
	return objectType == "response" && hasStatus
}

func (s *Service) technicalAuditFailure(result AuditResult) bool {
	if result.Error != "" {
		return true
	}
	if result.Action == "review" && len(result.Categories) == 0 &&
		len(result.Findings) == 0 && len(result.Evidence) == 0 {
		return true
	}
	reason := strings.ToLower(result.Reason)
	return result.Action == "review" &&
		(strings.Contains(reason, "internal audit failure") ||
			strings.Contains(reason, "内部审计失败") ||
			strings.Contains(reason, "audit status 503") ||
			strings.Contains(reason, "dial tcp") ||
			strings.Contains(reason, "no such host") ||
			strings.Contains(reason, "context deadline exceeded") ||
			strings.Contains(reason, "llm status"))
}

func MergeResults(results []AuditResult) []AuditResult {
	sort.Slice(results, func(i, j int) bool { return results[i].AuditedAt.Before(results[j].AuditedAt) })
	return results
}
